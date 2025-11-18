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
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use futures::future::BoxFuture;
    use simple_dns::{Name, Packet, Question, QCLASS, QTYPE};
    use wstd::http::{Body, Client, HeaderValue, Request};

    use crate::{dns::Lookup, DKIMError};

    pub struct WasiCloudflareLookup {}

    impl Lookup for WasiCloudflareLookup {
        fn lookup_txt<'a>(
            &'a self,
            name: &'a str,
        ) -> BoxFuture<'a, Result<Vec<String>, crate::DKIMError>> {
            Box::pin(async move {
                let records = lookup_txt_cloudflare(name).await?;
                Ok(records
                    .into_iter()
                    .map(|rec| match rec.value {
                        Some(v) => format!("{}={}", rec.key, v),
                        None => rec.key,
                    })
                    .collect())
            })
        }
    }

    pub struct TxtRecord {
        pub key: String,
        pub value: Option<String>,
    }

    /// Look up TXT records for `domain` via DNS-over-HTTPS (Cloudflare) using wasi:http+wstd.
    pub async fn lookup_txt_cloudflare(domain: &str) -> Result<Vec<TxtRecord>, DKIMError> {
        lookup_txt(domain, |query_bytes| {
            let encoded = URL_SAFE_NO_PAD.encode(query_bytes);
            format!("https://cloudflare-dns.com/dns-query?dns={encoded}")
        })
        .await
    }

    /// Look up TXT records for `domain` via DNS-over-HTTPS (you provide the endpoint) using wasi:http+wstd.
    pub async fn lookup_txt(
        domain: &str,
        endpoint_constructor: impl FnOnce(&[u8]) -> String,
    ) -> Result<Vec<TxtRecord>, DKIMError> {
        // 1. Build a DNS query packet for QTYPE=TXT, QCLASS=IN
        let mut packet = Packet::new_query(0x1234); // arbitrary ID

        // Name::new_unchecked assumes `domain` is a valid DNS name; if you want
        // extra safety, check/normalize first.
        let name = Name::new_unchecked(domain);

        let question = Question::new(
            name,
            QTYPE::TYPE(simple_dns::TYPE::TXT),
            QCLASS::CLASS(simple_dns::CLASS::IN),
            false,
        );
        packet.questions.push(question);

        // Serialize DNS query to wire format
        let query_bytes = packet
            .build_bytes_vec_compressed()
            .map_err(|e| DKIMError::SimpleDns(e.to_string()))?;

        let url = endpoint_constructor(&query_bytes);

        // 3. Build HTTP GET request via wstd
        let request = Request::get(&url)
            .header(
                "Accept",
                HeaderValue::from_static("application/dns-message"),
            )
            .body(Body::empty())
            .map_err(|e| DKIMError::Http(e.to_string()))?; // GET body is empty

        // 4. Send request via wasi:http (through wstd::http::Client)
        let response = Client::new()
            .send(request)
            .await
            .map_err(|e| DKIMError::Http(e.to_string()))?;

        if !response.status().is_success() {
            return Err(DKIMError::Http(format!(
                "DoH request failed with status {}",
                response.status()
            )));
        }

        // 5. Read raw DNS response bytes
        let mut body = response.into_body();
        let body_bytes = body
            .contents()
            .await
            .map_err(|e| DKIMError::Http(e.to_string()))?;

        // 6. Parse DNS response with simple-dns
        let resp_packet = Packet::parse(&body_bytes[..])
            .map_err(|e| DKIMError::Http(format!("Failed to parse DNS response: {e}")))?;

        // 7. Extract TXT RDATA from answer section
        use simple_dns::rdata::RData;

        let mut txts = Vec::new();
        for rr in resp_packet.answers {
            if let RData::TXT(txt_rdata) = rr.rdata {
                // TXT RDATA is typically a list of CharacterString segments;
                // join them into a single string per RR.
                for (key, value) in txt_rdata.iter_raw() {
                    txts.push(TxtRecord {
                        key: String::from_utf8_lossy(key).to_string(),
                        value: value.map(|v| String::from_utf8_lossy(v).to_string()),
                    });
                }
            }
        }

        Ok(txts)
    }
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
