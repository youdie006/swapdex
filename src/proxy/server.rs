//! HTTP framing with a bounded bridge to the synchronous account handlers.
//!
//! Each available fragment can reach the socket immediately. A failed body
//! closes its connection through Hyper instead of emitting a successful EOF or
//! releasing a partially written response for another request to reuse.

use http_body_util::BodyExt;
use hyper::body::{Body as HttpBody, Bytes, Frame, Incoming, SizeHint};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use std::io::{self, Read};
use std::net::{SocketAddr, TcpListener, ToSocketAddrs};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::task::{Context, Poll};
use std::thread::JoinHandle;
use tiny_http::{Header, Method, Response};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc as body_channel, oneshot};

#[cfg(test)]
mod tests;

/// Set once the process has been asked to stop. The responses already
/// streaming are finished; a request that arrives meanwhile is told to retry,
/// which reaches the proxy that replaces this one.
pub(super) static STOPPING: AtomicBool = AtomicBool::new(false);

/// Whether a stopping proxy turns new requests away. Claude Code retries the
/// 503 until the replacement answers; Codex gives up within seconds and shows
/// the refusal, so the Codex proxy keeps serving until it exits.
pub(super) static REFUSE_WHILE_STOPPING: AtomicBool = AtomicBool::new(true);

/// Requests being read or handled, and answers that have not left yet.
static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);

pub(super) fn in_flight() -> usize {
    IN_FLIGHT.load(Ordering::SeqCst)
}

/// A retryable refusal for a request that arrives while the proxy stops. The
/// connection is closed so the client's retry opens a new one.
fn restarting() -> hyper::Response<Body> {
    let text = br#"{"type":"error","error":{"type":"overloaded_error","message":"swapdex proxy is restarting - retry"}}"#;
    let (sender, receiver) = body_channel::channel(1);
    let _ = sender.try_send(BodyEvent::Data(Bytes::from_static(text)));
    let mut response = hyper::Response::new(Body {
        receiver,
        remaining: Some(text.len() as u64),
        complete: false,
        flush_pending: false,
        counted: None,
        unsent: None,
    });
    *response.status_mut() = hyper::StatusCode::SERVICE_UNAVAILABLE;
    let headers = response.headers_mut();
    headers.insert(
        "content-type",
        hyper::header::HeaderValue::from_static("application/json"),
    );
    headers.insert("retry-after", hyper::header::HeaderValue::from_static("1"));
    headers.insert(
        "connection",
        hyper::header::HeaderValue::from_static("close"),
    );
    response
}

pub(super) struct Server {
    addr: SocketAddr,
    requests: Mutex<mpsc::Receiver<io::Result<Request>>>,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl Server {
    pub fn http(addr: impl ToSocketAddrs) -> io::Result<Self> {
        Self::start(TcpListener::bind(addr)?, None, false)
    }

    /// Serve on the listening socket the supervisor opened. It outlives this
    /// process, so a stopping proxy stops accepting and the kernel holds new
    /// connections for the next instance instead of refusing them.
    pub fn adopt(listener: TcpListener) -> io::Result<Self> {
        Self::start(listener, None, true)
    }

    /// The same listener speaking TLS. Requests from it report `is_tls()`.
    pub fn tls(
        addr: impl ToSocketAddrs,
        config: std::sync::Arc<tokio_rustls::rustls::ServerConfig>,
    ) -> io::Result<Self> {
        Self::start(
            TcpListener::bind(addr)?,
            Some(tokio_rustls::TlsAcceptor::from(config)),
            false,
        )
    }

    fn start(
        listener: TcpListener,
        tls: Option<tokio_rustls::TlsAcceptor>,
        held: bool,
    ) -> io::Result<Self> {
        let addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let (requests, receiver) = mpsc::channel();
        let (stop, stopped) = oneshot::channel();
        let thread = std::thread::Builder::new()
            .name("swapdex-http".into())
            .spawn(move || {
                runtime.block_on(async move {
                    tokio::select! {
                        _ = stopped => {}
                        _ = accept_loop(listener, tls, requests, held) => {}
                    }
                });
            })?;
        Ok(Self {
            addr,
            requests: Mutex::new(receiver),
            stop: Some(stop),
            thread: Some(thread),
        })
    }

    pub fn server_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn recv(&self) -> io::Result<Request> {
        self.requests
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .recv()
            .map_err(|_| io::Error::other("HTTP listener stopped"))?
    }
}

async fn accept_loop(
    listener: TcpListener,
    tls: Option<tokio_rustls::TlsAcceptor>,
    requests: mpsc::Sender<io::Result<Request>>,
    held: bool,
) {
    let listener = match tokio::net::TcpListener::from_std(listener) {
        Ok(listener) => listener,
        Err(error) => {
            let _ = requests.send(Err(error));
            return;
        }
    };
    let secure = tls.is_some();
    loop {
        // Checked before every accept: under steady traffic one is always
        // ready, so a stop noticed only while idle would never be noticed.
        if held && STOPPING.load(Ordering::SeqCst) {
            break;
        }
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            _ = tokio::time::sleep(std::time::Duration::from_millis(50)), if held => continue,
        };
        let (socket, _) = match accepted {
            Ok(pair) => pair,
            Err(error) => {
                let _ = requests.send(Err(error));
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                continue;
            }
        };
        let requests = requests.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            let unsent = Unsent::default();
            let owed = unsent.clone();
            let service =
                service_fn(move |request| receive(request, requests.clone(), secure, owed.clone()));
            // Flush when a producer is waiting for more bytes.
            // Half-close permits a client to finish uploading
            // before waiting for its streamed response.
            let mut builder = http1::Builder::new();
            builder
                .timer(TokioTimer::new())
                .header_read_timeout(std::time::Duration::from_secs(30))
                .half_close(true)
                .keep_alive(true)
                .pipeline_flush(false);
            match tls {
                Some(acceptor) => {
                    // A handshake that fails - a client that does not trust
                    // this certificate, say - is that client's problem alone.
                    if let Ok(stream) = acceptor.accept(socket).await {
                        let _ = builder
                            .serve_connection(TokioIo::new(Socket { stream, unsent }), service)
                            .await;
                    }
                }
                None => {
                    let _ = builder
                        .serve_connection(
                            TokioIo::new(Socket {
                                stream: socket,
                                unsent,
                            }),
                            service,
                        )
                        .await;
                }
            }
        });
    }
    // Only a held socket gets here. Returning would end the runtime and cut
    // the connections still being served, so wait for the process to exit.
    drop(listener);
    std::future::pending::<()>().await;
}

/// The listening socket the supervisor opened for this process, when it was
/// started by socket activation: systemd passes it as fd 3 and names this
/// pid in LISTEN_PID, launchd hands it over through `launch_activate_socket`.
pub(super) fn inherited_listener() -> Option<TcpListener> {
    #[cfg(target_os = "macos")]
    {
        launchd_listener()
    }
    #[cfg(not(target_os = "macos"))]
    {
        let fd = systemd_fd(
            std::env::var("LISTEN_PID").ok().as_deref(),
            std::env::var("LISTEN_FDS").ok().as_deref(),
            std::process::id(),
        )?;
        // The variables name this pid, so a child ignores them; the fd itself
        // must not leak into one.
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        let listener = unsafe { <TcpListener as std::os::fd::FromRawFd>::from_raw_fd(fd) };
        listener.local_addr().ok().map(|_| listener)
    }
}

/// fd 3 when LISTEN_PID names this process and LISTEN_FDS passes at least one.
#[cfg(not(target_os = "macos"))]
fn systemd_fd(pid: Option<&str>, fds: Option<&str>, me: u32) -> Option<i32> {
    let named = pid?.parse::<u32>().ok()? == me;
    (named && fds?.parse::<u32>().ok()? >= 1).then_some(3)
}

#[cfg(target_os = "macos")]
fn launchd_listener() -> Option<TcpListener> {
    use std::os::raw::{c_char, c_int};
    extern "C" {
        fn launch_activate_socket(
            name: *const c_char,
            fds: *mut *mut c_int,
            cnt: *mut usize,
        ) -> c_int;
    }
    let mut fds: *mut c_int = std::ptr::null_mut();
    let mut count = 0usize;
    // The key of the plist's Sockets entry; see `service::launchd_plist`.
    let rc = unsafe { launch_activate_socket(c"Listeners".as_ptr(), &mut fds, &mut count) };
    if rc != 0 || fds.is_null() {
        return None;
    }
    let all = unsafe { std::slice::from_raw_parts(fds, count) }.to_vec();
    unsafe { libc::free(fds.cast()) };
    let (&first, rest) = all.split_first()?;
    for &fd in rest {
        unsafe { libc::close(fd) };
    }
    let listener = unsafe { <TcpListener as std::os::fd::FromRawFd>::from_raw_fd(first) };
    listener.local_addr().ok().map(|_| listener)
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

pub(super) struct Request {
    method: Method,
    path: String,
    headers: Vec<Header>,
    body: Vec<u8>,
    response: Option<oneshot::Sender<hyper::Response<Body>>>,
    secure: bool,
    _counted: Counted,
}

/// One count in `IN_FLIGHT`, for as long as it lives.
struct Counted;

impl Counted {
    fn enter() -> Self {
        IN_FLIGHT.fetch_add(1, Ordering::SeqCst);
        Counted
    }
}

impl Drop for Counted {
    fn drop(&mut self) {
        IN_FLIGHT.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The counts of answers a connection has taken in full and not yet sent.
type Unsent = Arc<Mutex<Vec<Counted>>>;

/// A client's connection. hyper flushes it only once everything it has queued is
/// written, so a flush that succeeds means every answer finished before it has
/// left the process.
struct Socket<S> {
    stream: S,
    unsent: Unsent,
}

impl<S: AsyncRead + Unpin> AsyncRead for Socket<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Socket<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let flushed = std::task::ready!(Pin::new(&mut self.stream).poll_flush(cx));
        self.unsent
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .clear();
        Poll::Ready(flushed)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }

    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write_vectored(cx, bufs)
    }
}

async fn receive(
    request: hyper::Request<Incoming>,
    requests: mpsc::Sender<io::Result<Request>>,
    secure: bool,
    unsent: Unsent,
) -> io::Result<hyper::Response<Body>> {
    if STOPPING.load(Ordering::SeqCst) && REFUSE_WHILE_STOPPING.load(Ordering::SeqCst) {
        return Ok(restarting());
    }
    // Counted from here, not once the body has arrived: a stop that sees
    // nothing in flight exits, and would cut a request still uploading.
    let counted = Counted::enter();
    let (parts, body) = request.into_parts();
    let body = body.collect().await.map_err(io::Error::other)?.to_bytes();
    let (response, received) = oneshot::channel();
    let request = Request {
        method: parts
            .method
            .as_str()
            .parse()
            .map_err(|_| io::Error::other("invalid HTTP request method"))?,
        path: parts
            .uri
            .path_and_query()
            .map_or("/", |p| p.as_str())
            .to_owned(),
        headers: parts
            .headers
            .iter()
            .filter_map(|(name, value)| {
                Header::from_bytes(name.as_str().as_bytes(), value.as_bytes()).ok()
            })
            .collect(),
        body: body.to_vec(),
        response: Some(response),
        secure,
        _counted: counted,
    };
    requests
        .send(Ok(request))
        .map_err(|_| io::Error::other("HTTP handler stopped"))?;
    let mut response = received
        .await
        .map_err(|_| io::Error::other("HTTP handler stopped before responding"))?;
    response.body_mut().unsent = Some(unsent);
    Ok(response)
}

impl Request {
    pub fn method(&self) -> &Method {
        &self.method
    }
    pub fn url(&self) -> &str {
        &self.path
    }
    pub fn headers(&self) -> &[Header] {
        &self.headers
    }
    /// Arrived on the TLS listener - the one Codex's `chatgpt_base_url` names.
    pub fn is_tls(&self) -> bool {
        self.secure
    }
    pub fn take_body(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.body)
    }

    pub fn respond<R: Read>(mut self, response: Response<R>) -> io::Result<()> {
        let (sender, receiver) = body_channel::channel(1);
        let mut output = hyper::Response::builder().status(response.status_code().0);
        for header in response.headers() {
            output = output.header(header.field.as_str().as_str(), header.value.as_str());
        }
        let output = output
            .body(Body {
                receiver,
                remaining: response.data_length().map(|n| n as u64),
                complete: response.data_length() == Some(0),
                flush_pending: true,
                // The handler is done with it before the client has it.
                counted: Some(Counted::enter()),
                unsent: None,
            })
            .map_err(io::Error::other)?;
        self.response
            .take()
            .expect("one response")
            .send(output)
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "client disconnected"))?;
        if response.data_length() == Some(0) {
            return Ok(());
        }
        let mut remaining = response.data_length();
        let mut reader = response.into_reader();
        let mut buffer = [0; 16 * 1024];
        loop {
            let capacity = remaining.unwrap_or(buffer.len()).min(buffer.len());
            let event = match reader.read(&mut buffer[..capacity]) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    let _ = sender.blocking_send(BodyEvent::Failed(io::Error::new(
                        error.kind(),
                        error.to_string(),
                    )));
                    return Err(error);
                }
                Ok(0) if remaining.is_some_and(|left| left > 0) => {
                    let error = io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "response ended before its declared length",
                    );
                    let _ = sender.blocking_send(BodyEvent::Failed(io::Error::new(
                        error.kind(),
                        error.to_string(),
                    )));
                    return Err(error);
                }
                Ok(0) => BodyEvent::Done,
                Ok(count) => {
                    if let Some(left) = &mut remaining {
                        *left -= count;
                    }
                    BodyEvent::Data(Bytes::copy_from_slice(&buffer[..count]))
                }
            };
            let done = matches!(event, BodyEvent::Done);
            sender
                .blocking_send(event)
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "client disconnected"))?;
            if done || remaining == Some(0) {
                return Ok(());
            }
        }
    }
}

impl Drop for Request {
    fn drop(&mut self) {
        if let Some(sender) = self.response.take() {
            let (_, receiver) = body_channel::channel(1);
            let mut response = hyper::Response::new(Body {
                receiver,
                remaining: Some(0),
                complete: true,
                flush_pending: false,
                counted: Some(Counted::enter()),
                unsent: None,
            });
            *response.status_mut() = hyper::StatusCode::INTERNAL_SERVER_ERROR;
            let _ = sender.send(response);
        }
    }
}

enum BodyEvent {
    Data(Bytes),
    Done,
    Failed(io::Error),
}

struct Body {
    receiver: body_channel::Receiver<BodyEvent>,
    remaining: Option<u64>,
    complete: bool,
    flush_pending: bool,
    counted: Option<Counted>,
    /// Where the count goes once hyper has taken the whole answer. It still has
    /// to write it.
    unsent: Option<Unsent>,
}

impl Drop for Body {
    fn drop(&mut self) {
        if let (Some(counted), Some(unsent)) = (self.counted.take(), self.unsent.take()) {
            unsent
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .push(counted);
        }
    }
}

impl HttpBody for Body {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<io::Result<Frame<Bytes>>>> {
        if self.complete {
            return Poll::Ready(None);
        }
        // Give HTTP framing a flush point before reading more. Even if the
        // producer already queued the next fragment or an error, the headers
        // and preceding bytes must reach the socket first.
        if self.flush_pending {
            self.flush_pending = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        match self.receiver.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(BodyEvent::Data(data))) => {
                self.flush_pending = true;
                if let Some(remaining) = &mut self.remaining {
                    *remaining = remaining.saturating_sub(data.len() as u64);
                }
                self.complete = self.remaining == Some(0);
                Poll::Ready(Some(Ok(Frame::data(data))))
            }
            Poll::Ready(Some(BodyEvent::Done)) => {
                self.complete = true;
                Poll::Ready(None)
            }
            Poll::Ready(event) => {
                self.complete = true;
                let error = match event {
                    Some(BodyEvent::Failed(error)) => error,
                    _ => io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "response producer stopped before EOF",
                    ),
                };
                Poll::Ready(Some(Err(error)))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.complete
    }
    fn size_hint(&self) -> SizeHint {
        let mut hint = SizeHint::new();
        if let Some(remaining) = self.remaining {
            hint.set_exact(remaining);
        }
        hint
    }
}
