use futures::future::BoxFuture;

/// A trait for entities that perform DNS resolution.
pub trait Lookup: Sync + Send {
    fn lookup_txt<'a>(
        &'a self,
        name: &'a str,
    ) -> BoxFuture<'a, Result<Vec<String>, crate::DKIMError>>;
}

#[cfg(feature = "wasi-resolver")]
pub mod wasi {
    // TODO
}

#[cfg(feature = "native-resolver")]
pub mod native {
    use super::Lookup;
    use crate::DKIMError;
    use futures::future::BoxFuture;
    use hickory_resolver::{ResolveError, ResolveErrorKind, TokioResolver};
    use std::sync::Arc;

    fn to_lookup_error(err: ResolveError) -> DKIMError {
        match err.kind() {
            ResolveErrorKind::Proto { .. } => DKIMError::NoKeyForSignature,
            _ => DKIMError::KeyUnavailable(format!("failed to query DNS: {}", err)),
        }
    }

    // Technically we should be able to implemement Lookup for TokioAsyncResolver
    // directly but it's failing for some reason.
    struct TokioAsyncResolverWrapper {
        inner: TokioResolver,
    }
    impl Lookup for TokioAsyncResolverWrapper {
        fn lookup_txt<'a>(
            &'a self,
            name: &'a str,
        ) -> BoxFuture<'a, Result<Vec<String>, DKIMError>> {
            Box::pin(async move {
                self.inner
                    .txt_lookup(name)
                    .await
                    .map_err(to_lookup_error)?
                    .into_iter()
                    .map(|txt| {
                        Ok(txt
                            .iter()
                            .map(|data| String::from_utf8_lossy(data))
                            .collect())
                    })
                    .collect()
            })
        }
    }

    pub fn from_tokio_resolver(resolver: TokioResolver) -> Arc<dyn Lookup> {
        Arc::new(TokioAsyncResolverWrapper { inner: resolver })
    }
}
