use crate::tunnel::{
    OpenTunnel,
    upstream::{BoundTunnel, ConnectionForward, ForwardRequest, SetupForward},
};
use std::io;
use tokio::{sync::watch, time::Instant};

#[derive(Clone)]
pub struct CurrentForward<O: OpenTunnel>(watch::Receiver<Option<O>>);
impl<O: OpenTunnel> CurrentForward<O> {
    pub fn channel() -> (watch::Sender<Option<O>>, Self) {
        let (tx, rx) = watch::channel(None);
        (tx, Self(rx))
    }
}
#[async_trait::async_trait]
impl<O: OpenTunnel + Sync> SetupForward for CurrentForward<O> {
    type S = O::S;
    type R = O::R;
    async fn setup(
        &mut self,
        request: &ForwardRequest,
        deadline: Instant,
    ) -> io::Result<BoundTunnel<Self::S, Self::R>> {
        let opener = if self.0.has_changed().is_err() {
            None
        } else {
            self.0.borrow().clone()
        };
        let opener = opener.ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotConnected, "reverse carrier unavailable")
        })?;
        ConnectionForward::new(opener)
            .setup(request, deadline)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::io::{DuplexStream, ReadHalf, WriteHalf};
    #[derive(Clone, Default)]
    struct Opener(Arc<AtomicUsize>);
    #[async_trait::async_trait]
    impl OpenTunnel for Opener {
        type S = WriteHalf<DuplexStream>;
        type R = ReadHalf<DuplexStream>;
        async fn open_tunnel(&mut self) -> io::Result<crate::tunnel::Tunnel<Self::S, Self::R>> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(io::Error::other("carrier opened"))
        }
    }
    #[tokio::test]
    async fn gaps_replacements_and_publisher_drop_invalidate_availability() {
        let (tx, mut current) = CurrentForward::channel();
        let a = Opener::default();
        let b = Opener::default();
        let deadline = || Instant::now() + std::time::Duration::from_secs(1);
        let error = current
            .setup(&ForwardRequest::Udp, deadline())
            .await
            .err()
            .unwrap();
        assert_eq!(error.kind(), io::ErrorKind::NotConnected);
        tx.send_replace(Some(a.clone()));
        let _ = current.setup(&ForwardRequest::Udp, deadline()).await;
        tx.send_replace(None);
        assert_eq!(
            current
                .setup(&ForwardRequest::Udp, deadline())
                .await
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::NotConnected
        );
        tx.send_replace(Some(b.clone()));
        let _ = current.setup(&ForwardRequest::Udp, deadline()).await;
        drop(tx);
        assert_eq!(
            current
                .setup(&ForwardRequest::Udp, deadline())
                .await
                .err()
                .unwrap()
                .kind(),
            io::ErrorKind::NotConnected
        );
        assert_eq!(a.0.load(Ordering::SeqCst), 1);
        assert_eq!(b.0.load(Ordering::SeqCst), 1);
    }
}
