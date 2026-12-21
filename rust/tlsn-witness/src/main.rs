//! `vantage-tlsn`: real TLSNotary witnesses for Vantage Tier 2.
//!
//! A miner (prover) and a validator (notary) jointly run the TLS client in MPC, so the prover
//! cannot forge what a public HTTPS server sent, and the notary never sees the plaintext it does
//! not disclose. The notary signs an attestation; the prover derives a presentation that reveals
//! chosen parts of the transcript; anyone holding the notary's public key verifies it.
//!
//!   vantage-tlsn notary  --listen 127.0.0.1:7047 --key-file notary.key
//!   vantage-tlsn prove   --notary 127.0.0.1:7047 --url https://host/path --out-prefix out/w1
//!   vantage-tlsn present --out-prefix out/w1
//!   vantage-tlsn verify  --presentation out/w1.presentation.tlsn --expect-notary <hex>
//!
//! TLSNotary supports TLS 1.2 servers only; a TLS 1.3-only server fails the handshake.

use std::future::IntoFuture;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use bincode::Options as _;
use clap::{Parser, Subcommand};
use futures::io::{AsyncReadExt as _, AsyncWriteExt as _};
use http_body_util::Full;
use hyper::{body::Bytes, Request, Uri};
use hyper_util::rt::TokioIo;
use serde::de::DeserializeOwned;
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Semaphore;
use tokio_util::compat::{FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt};

use tlsn::{
    attestation::{
        presentation::{Presentation, PresentationOutput},
        request::{Request as AttestationRequest, RequestConfig},
        signing::{Secp256k1Signer, VerifyingKey},
        Attestation, AttestationConfig, CryptoProvider, Secrets,
    },
    config::{
        prove::ProveConfig, prover::ProverConfig, tls::TlsClientConfig,
        tls_commit::mpc::MpcTlsConfig, verifier::VerifierConfig,
    },
    connection::{CertBinding, ConnectionInfo, HandshakeData, ServerName, TranscriptLength},
    prover::ProverOutput,
    transcript::{ContentType, TranscriptCommitConfig},
    verifier::{VerifierCommitStart, VerifierOutput},
    webpki::RootCertStore,
    Session,
};
use tlsn_formats::http::{DefaultHttpCommitter, HttpCommit, HttpTranscript};

const USER_AGENT: &str = "vantage-tlsn/0.1";
const SESSION_LIMIT_S: u64 = 150;
const MAX_MSG_BYTES: u64 = 16 * 1024 * 1024;
const MAX_CONCURRENT_SESSIONS: usize = 32;

fn bincode_deserialize_bounded<T: DeserializeOwned>(bytes: &[u8], limit: u64) -> Result<T> {
    if (bytes.len() as u64) > limit {
        bail!("payload exceeds maximum size of {limit} bytes");
    }
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .allow_trailing_bytes()
        .with_limit(limit)
        .deserialize(bytes)
        .context("bounded bincode deserialize failed")
}

async fn read_bounded<R: futures::io::AsyncRead + Unpin>(
    reader: &mut R,
    max_bytes: u64,
) -> Result<Vec<u8>> {
    let mut buf = Vec::new();
    reader
        .take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .await?;
    if (buf.len() as u64) > max_bytes {
        bail!("message exceeds maximum size of {max_bytes} bytes");
    }
    Ok(buf)
}

fn read_file_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let meta = std::fs::metadata(path)?;
    if meta.len() > max_bytes {
        bail!(
            "file {} exceeds maximum size of {max_bytes} bytes",
            path.display()
        );
    }
    let bytes = std::fs::read(path)?;
    if (bytes.len() as u64) > max_bytes {
        bail!(
            "file {} exceeds maximum size of {max_bytes} bytes",
            path.display()
        );
    }
    Ok(bytes)
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    if ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
    {
        return false;
    }
    // 0.0.0.0/8 ("this network")
    if o[0] == 0 {
        return false;
    }
    // CGNAT 100.64.0.0/10
    if o[0] == 100 && (o[1] & 0b1100_0000) == 64 {
        return false;
    }
    // IETF protocol assignments 192.0.0.0/24
    if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        return false;
    }
    // Benchmarking 198.18.0.0/15
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return false;
    }
    // Reserved / Future use 240.0.0.0/4
    if o[0] >= 240 {
        return false;
    }
    true
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_ipv4(v4);
    }
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    let segs = ip.segments();
    // Unique local fc00::/7
    if (segs[0] & 0xfe00) == 0xfc00 {
        return false;
    }
    // Link-local fe80::/10
    if (segs[0] & 0xffc0) == 0xfe80 {
        return false;
    }
    // Site-local deprecated fec0::/10
    if (segs[0] & 0xffc0) == 0xfec0 {
        return false;
    }
    // Documentation 2001:db8::/32
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return false;
    }
    // NAT64 well-known prefix 64:ff9b::/96 (check embedded IPv4)
    if segs[0] == 0x0064
        && segs[1] == 0xff9b
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0
        && segs[5] == 0
    {
        let octs = ip.octets();
        let v4 = Ipv4Addr::new(octs[12], octs[13], octs[14], octs[15]);
        return is_public_ipv4(v4);
    }
    // NAT64 local-use 64:ff9b:1::/48
    if segs[0] == 0x0064 && segs[1] == 0xff9b && segs[2] == 0x0001 {
        return false;
    }
    // Discard 100::/64
    if segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 {
        return false;
    }
    // 6to4 2002::/16 and Teredo 2001:0000::/32
    if segs[0] == 0x2002 || (segs[0] == 0x2001 && segs[1] == 0x0000) {
        return false;
    }
    true
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

async fn resolve_public_target(host: &str, port: u16) -> Result<SocketAddr> {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if lower.is_empty() || lower == "localhost" || lower.ends_with(".localhost") {
        bail!("SSRF blocked: non-public host {host}");
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .with_context(|| format!("DNS resolution failed for {host}:{port}"))?
        .collect();
    if addrs.is_empty() {
        bail!("DNS resolution returned no addresses for {host}:{port}");
    }
    for addr in &addrs {
        if !is_public_ip(addr.ip()) {
            bail!(
                "SSRF blocked: host {host} resolved to non-public IP {}",
                addr.ip()
            );
        }
    }
    Ok(addrs[0])
}

#[derive(Parser)]
#[command(about = "TLSNotary witnesses for Vantage Tier 2")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run a notary (the validator's role). Prints its public key.
    Notary {
        #[arg(long, default_value = "127.0.0.1:7047")]
        listen: String,
        /// secp256k1 key file (32 raw bytes, created if missing). Keep it out of git.
        #[arg(long)]
        key_file: PathBuf,
        /// Exit after this many sessions (0 = run forever).
        #[arg(long, default_value_t = 0)]
        sessions: u32,
    },
    /// Notarize one HTTPS request (the miner's role).
    Prove {
        #[arg(long)]
        notary: String,
        #[arg(long)]
        url: String,
        #[arg(long, default_value = "GET")]
        method: String,
        /// Request body (e.g. a JSON-RPC call for POST).
        #[arg(long)]
        body: Option<String>,
        /// Extra request header as NAME:VALUE (repeatable), e.g. the challenge nonce
        /// `X-Vantage-Nonce:<nonce>` that binds the witness to one validator challenge.
        #[arg(long = "header")]
        headers: Vec<String>,
        #[arg(long, default_value_t = 1 << 12)]
        max_sent: usize,
        #[arg(long, default_value_t = 1 << 14)]
        max_recv: usize,
        #[arg(long)]
        out_prefix: PathBuf,
        #[arg(long, default_value_t = 120)]
        timeout_s: u64,
    },
    /// Build a presentation: request headers except User-Agent, and the whole response except
    /// Set-Cookie values.
    Present {
        #[arg(long)]
        out_prefix: PathBuf,
    },
    /// Verify a presentation and print what it proves as JSON.
    Verify {
        #[arg(long)]
        presentation: PathBuf,
        /// Refuse unless the attestation is signed by this notary key (hex, SEC1 compressed).
        #[arg(long)]
        expect_notary: Option<String>,
        /// Also write the verified response body (undisclosed bytes as zeros) to this file.
        #[arg(long)]
        dump_body: Option<PathBuf>,
    },
}

fn file(prefix: &Path, kind: &str) -> PathBuf {
    let mut s = prefix.as_os_str().to_owned();
    s.push(format!(".{kind}.tlsn"));
    PathBuf::from(s)
}

fn load_or_create_key(path: &Path) -> Result<k256::ecdsa::SigningKey> {
    match std::fs::read(path) {
        Ok(bytes) => {
            return k256::ecdsa::SigningKey::from_slice(&bytes).context("bad notary key file");
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            return Err(e).with_context(|| format!("failed to read notary key {}", path.display()));
        }
    }
    let key = k256::ecdsa::SigningKey::random(&mut rand::rngs::OsRng);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .with_context(|| format!("failed to create notary key {}", path.display()))?;
    std::io::Write::write_all(&mut f, &key.to_bytes())?;
    Ok(key)
}

fn notary_pubkey_hex(key: &k256::ecdsa::SigningKey) -> String {
    hex::encode(key.verifying_key().to_encoded_point(true).as_bytes())
}

#[tokio::main]
async fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Notary {
            listen,
            key_file,
            sessions,
        } => run_notary(&listen, &key_file, sessions).await,
        Cmd::Prove {
            notary,
            url,
            method,
            body,
            headers,
            max_sent,
            max_recv,
            out_prefix,
            timeout_s,
        } => {
            let started = Instant::now();
            let out = tokio::time::timeout(
                Duration::from_secs(timeout_s),
                prove(
                    &notary,
                    &url,
                    &method,
                    body,
                    &headers,
                    max_sent,
                    max_recv,
                    &out_prefix,
                ),
            )
            .await
            .map_err(|_| anyhow!("timed out after {timeout_s} s"))??;
            let mut out = out;
            out["total_ms"] = json!(started.elapsed().as_millis());
            println!("{}", serde_json::to_string_pretty(&out)?);
            Ok(())
        }
        Cmd::Present { out_prefix } => present(&out_prefix),
        Cmd::Verify {
            presentation,
            expect_notary,
            dump_body,
        } => verify(
            &presentation,
            expect_notary.as_deref(),
            dump_body.as_deref(),
        ),
    }
}

async fn run_notary(listen: &str, key_file: &Path, sessions: u32) -> Result<()> {
    let key = load_or_create_key(key_file)?;
    let listener = tokio::net::TcpListener::bind(listen).await?;
    println!(
        "{}",
        json!({"notary": listen, "public_key": notary_pubkey_hex(&key), "alg": "secp256k1"})
    );
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_SESSIONS));
    let mut served = 0u32;
    let mut tasks = Vec::new();
    loop {
        let permit = sem
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| anyhow!("notary concurrency semaphore closed"))?;
        let (socket, peer) = listener.accept().await?;
        socket.set_nodelay(true)?;
        let key = key.clone();
        // Each session runs on its own task, bounded by concurrency and session timeout.
        let handle = tokio::spawn(async move {
            let _permit = permit;
            let t = Instant::now();
            let res = tokio::time::timeout(
                Duration::from_secs(SESSION_LIMIT_S),
                notarize_session(socket, &key),
            )
            .await
            .unwrap_or_else(|_| Err(anyhow!("session exceeded {SESSION_LIMIT_S} s")));
            match res {
                Ok(n) => println!(
                    "{}",
                    json!({"peer": peer.to_string(), "ok": true, "ms": t.elapsed().as_millis(), "sent": n.0, "recv": n.1})
                ),
                Err(e) => println!(
                    "{}",
                    json!({"peer": peer.to_string(), "ok": false, "error": format!("{e:#}")})
                ),
            }
        });
        if sessions != 0 {
            tasks.push(handle);
            served = served.saturating_add(1);
            if served >= sessions {
                for t in tasks {
                    let _ = t.await;
                }
                return Ok(());
            }
        }
    }
}

async fn notarize_session<S: AsyncWrite + AsyncRead + Send + Sync + Unpin + 'static>(
    socket: S,
    key: &k256::ecdsa::SigningKey,
) -> Result<(usize, usize)> {
    let session = Session::new(socket.compat());
    let (driver, mut handle) = session.split();
    let driver_task = tokio::spawn(driver);

    let verifier_config = VerifierConfig::builder()
        .root_store(RootCertStore::mozilla())
        .build()?;
    let verifier = match handle.new_verifier(verifier_config)?.commit().await? {
        VerifierCommitStart::Mpc(v) => v.accept().await?.run().await?,
        VerifierCommitStart::Proxy(v) => {
            v.reject(Some("this notary only runs MPC-TLS")).await?;
            bail!("prover asked for proxy mode");
        }
    };
    let (
        VerifierOutput {
            transcript_commitments,
            ..
        },
        verifier,
    ) = verifier.verify().await?.accept().await?;
    let tls = verifier.tls_transcript().clone();
    verifier.close().await?;

    let app_len = |records: &[tlsn::transcript::Record]| -> usize {
        records
            .iter()
            .filter(|r| matches!(r.typ, ContentType::ApplicationData))
            .map(|r| r.ciphertext.len())
            .sum()
    };
    let (sent_len, recv_len) = (app_len(tls.sent()), app_len(tls.recv()));

    handle.close();
    let mut socket = driver_task.await??;
    let request_bytes = read_bounded(&mut socket, MAX_MSG_BYTES).await?;
    let request: AttestationRequest = bincode_deserialize_bounded(&request_bytes, MAX_MSG_BYTES)?;

    let mut provider = CryptoProvider::default();
    provider
        .signer
        .set_signer(Box::new(Secp256k1Signer::new(&key.to_bytes())?));
    let mut cfg = AttestationConfig::builder();
    cfg.supported_signature_algs(Vec::from_iter(provider.signer.supported_algs()));
    let cfg = cfg.build()?;

    let CertBinding::V1_2(binding) = tls.certificate_binding() else {
        bail!("unsupported certificate binding (TLS 1.2 only)");
    };
    let sent_u32 = u32::try_from(sent_len).context("sent transcript length overflows u32")?;
    let recv_u32 = u32::try_from(recv_len).context("recv transcript length overflows u32")?;
    let mut builder = Attestation::builder(&cfg).accept_request(request)?;
    builder
        .connection_info(ConnectionInfo {
            time: tls.time(),
            version: tls.version(),
            transcript_length: TranscriptLength {
                sent: sent_u32,
                received: recv_u32,
            },
        })
        .server_ephemeral_key(binding.server_ephemeral_key.clone())
        .transcript_commitments(transcript_commitments);
    let attestation = builder.build(&provider)?;

    socket.write_all(&bincode::serialize(&attestation)?).await?;
    socket.close().await?;
    Ok((sent_len, recv_len))
}

fn split_url(url: &str) -> Result<(String, u16, String)> {
    let trimmed = url.trim().split('#').next().unwrap_or("").trim();
    let uri: Uri = trimmed.parse().context("invalid URL")?;
    if uri.scheme_str() != Some("https") {
        bail!("only https:// URLs");
    }
    let authority = uri.authority().ok_or_else(|| anyhow!("missing host"))?;
    if authority.as_str().contains('@') {
        bail!("userinfo not allowed in URL");
    }
    let host = authority
        .host()
        .trim_matches(|c| c == '[' || c == ']')
        .to_string();
    if host.is_empty() {
        bail!("missing host");
    }
    let port = authority.port_u16().unwrap_or(443);
    let path = uri
        .path_and_query()
        .map(|pq| {
            let s = pq.as_str();
            if s.starts_with('?') {
                format!("/{s}")
            } else if s.is_empty() {
                "/".to_string()
            } else {
                s.to_string()
            }
        })
        .unwrap_or_else(|| "/".to_string());
    Ok((host, port, path))
}

#[allow(clippy::too_many_arguments)]
async fn prove(
    notary: &str,
    url: &str,
    method: &str,
    body: Option<String>,
    headers: &[String],
    max_sent: usize,
    max_recv: usize,
    out_prefix: &Path,
) -> Result<serde_json::Value> {
    let (host, port, path) = split_url(url)?;
    let target_addr = resolve_public_target(&host, port).await?;
    let t_setup = Instant::now();
    let notary_socket = tokio::net::TcpStream::connect(notary)
        .await
        .context("connect notary")?;
    notary_socket.set_nodelay(true)?;
    let session = Session::new(notary_socket.compat());
    let (driver, mut handle) = session.split();
    let driver_task = tokio::spawn(driver);

    let prover = handle
        .new_prover(ProverConfig::builder().build()?)?
        .commit(
            MpcTlsConfig::builder()
                .max_sent_data(max_sent)
                .max_recv_data(max_recv)
                .build()?,
        )
        .await?;
    let setup_ms = t_setup.elapsed().as_millis();

    let t_tls = Instant::now();
    let server = tokio::net::TcpStream::connect(target_addr)
        .await
        .context("connect server")?;
    server.set_nodelay(true)?;
    let (tls_connection, prover) = prover.connect(
        TlsClientConfig::builder()
            .server_name(ServerName::Dns(host.as_str().try_into()?))
            .root_store(RootCertStore::mozilla())
            .build()?,
        server.compat(),
    )?;
    let tls_connection = TokioIo::new(tls_connection.compat());
    let prover_task = tokio::spawn(prover.into_future());
    let (mut sender, connection) = hyper::client::conn::http1::handshake(tls_connection).await?;
    let connection_task = tokio::spawn(connection);

    let mut req = Request::builder()
        .method(method)
        .uri(path.as_str())
        .header("Host", host.as_str())
        .header("Accept", "*/*")
        .header("Accept-Encoding", "identity")
        .header("Connection", "close")
        .header("User-Agent", USER_AGENT);
    if body.is_some() {
        req = req.header("Content-Type", "application/json");
    }
    for h in headers {
        let (name, value) = h
            .split_once(':')
            .ok_or_else(|| anyhow!("--header must be NAME:VALUE"))?;
        req = req.header(name.trim(), value.trim());
    }
    let request = req.body(Full::new(Bytes::from(body.unwrap_or_default())))?;
    let response = sender.send_request(request).await?;
    let status = response.status().as_u16();
    // Read the body to the end, then close from our side: some servers ignore
    // `Connection: close` and would otherwise keep the MPC-TLS session open.
    http_body_util::BodyExt::collect(response.into_body()).await?;
    drop(sender);
    let _ = connection_task.await;
    let mut prover = prover_task.await??;
    let tls_ms = t_tls.elapsed().as_millis();

    let t_commit = Instant::now();
    let mut builder = TranscriptCommitConfig::builder(prover.transcript());
    let parsed = HttpTranscript::parse(prover.transcript());
    match &parsed {
        Ok(t) => DefaultHttpCommitter::default().commit_transcript(&mut builder, t)?,
        Err(_) => {
            // Unparsed (e.g. unusual framing): commit the whole transcript in both directions.
            builder.commit_sent(&(0..prover.transcript().sent().len()))?;
            builder.commit_recv(&(0..prover.transcript().received().len()))?;
        }
    }
    let transcript_commit = builder.build()?;
    let mut rc = RequestConfig::builder();
    rc.transcript_commit(transcript_commit);
    let request_config = rc.build()?;
    let mut pc = ProveConfig::builder(prover.transcript());
    if let Some(c) = request_config.transcript_commit() {
        pc.transcript_commit(c.clone());
    }
    let ProverOutput {
        transcript_commitments,
        transcript_secrets,
        ..
    } = prover.prove(&pc.build()?).await?;
    let transcript = prover.transcript().clone();
    let tls = prover.tls_transcript().clone();
    prover.close().await?;

    let mut ab = AttestationRequest::builder(&request_config);
    ab.server_name(ServerName::Dns(host.as_str().try_into()?))
        .handshake_data(HandshakeData {
            certs: tls
                .server_cert_chain()
                .ok_or_else(|| anyhow!("no server cert chain"))?
                .to_vec(),
            sig: tls
                .server_signature()
                .ok_or_else(|| anyhow!("no server signature"))?
                .clone(),
            binding: tls.certificate_binding().clone(),
        })
        .transcript(transcript.clone())
        .transcript_commitments(transcript_secrets, transcript_commitments);
    let (request, secrets) = ab.build(&CryptoProvider::default())?;

    handle.close();
    let mut socket = driver_task.await??;
    socket.write_all(&bincode::serialize(&request)?).await?;
    socket.close().await?;
    let att_bytes = read_bounded(&mut socket, MAX_MSG_BYTES).await?;
    let attestation: Attestation = bincode_deserialize_bounded(&att_bytes, MAX_MSG_BYTES)?;
    request.validate(&attestation, &CryptoProvider::default())?;
    let notarize_ms = t_commit.elapsed().as_millis();

    if let Some(dir) = out_prefix.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let att_path = file(out_prefix, "attestation");
    std::fs::write(&att_path, bincode::serialize(&attestation)?)?;
    std::fs::write(file(out_prefix, "secrets"), bincode::serialize(&secrets)?)?;
    Ok(json!({
        "url": url, "server": host, "status": status,
        "sent_bytes": transcript.sent().len(), "recv_bytes": transcript.received().len(),
        "http_parsed": parsed.is_ok(),
        "setup_ms": setup_ms, "tls_and_request_ms": tls_ms, "commit_and_attest_ms": notarize_ms,
        "attestation_bytes": std::fs::metadata(&att_path)?.len(),
        "attestation": att_path,
    }))
}

fn present(out_prefix: &Path) -> Result<()> {
    let att_bytes = read_file_bounded(&file(out_prefix, "attestation"), MAX_MSG_BYTES)?;
    let sec_bytes = read_file_bounded(&file(out_prefix, "secrets"), MAX_MSG_BYTES)?;
    let attestation: Attestation = bincode_deserialize_bounded(&att_bytes, MAX_MSG_BYTES)?;
    let secrets: Secrets = bincode_deserialize_bounded(&sec_bytes, MAX_MSG_BYTES)?;
    let mut builder = secrets.transcript_proof_builder();
    match HttpTranscript::parse(secrets.transcript()) {
        Ok(t) => {
            let Some(request) = t.requests.first() else {
                bail!("parsed HTTP transcript contains no requests");
            };
            builder.reveal_sent(request.without_data())?;
            builder.reveal_sent(&request.request.target)?;
            for h in &request.headers {
                if h.name.as_str().eq_ignore_ascii_case("user-agent") {
                    builder.reveal_sent(h.without_value())?;
                } else {
                    builder.reveal_sent(h)?;
                }
            }
            if let Some(b) = &request.body {
                builder.reveal_sent(b)?;
            }
            // Whole response except Set-Cookie values (session cookies are not evidence).
            let Some(response) = t.responses.first() else {
                bail!("parsed HTTP transcript contains no responses");
            };
            builder.reveal_recv(response.without_data())?;
            for h in &response.headers {
                if h.name.as_str().eq_ignore_ascii_case("set-cookie") {
                    builder.reveal_recv(h.without_value())?;
                } else {
                    builder.reveal_recv(h)?;
                }
            }
            if let Some(b) = &response.body {
                builder.reveal_recv(b)?;
            }
        }
        Err(_) => {
            builder.reveal_sent(&(0..secrets.transcript().sent().len()))?;
            builder.reveal_recv(&(0..secrets.transcript().received().len()))?;
        }
    }
    let proof = builder.build()?;
    let provider = CryptoProvider::default();
    let mut pb = attestation.presentation_builder(&provider);
    pb.identity_proof(secrets.identity_proof())
        .transcript_proof(proof);
    let presentation: Presentation = pb.build()?;
    let path = file(out_prefix, "presentation");
    std::fs::write(&path, bincode::serialize(&presentation)?)?;
    println!(
        "{}",
        json!({"presentation": path, "bytes": std::fs::metadata(&path)?.len()})
    );
    Ok(())
}

fn verify(path: &Path, expect_notary: Option<&str>, dump_body: Option<&Path>) -> Result<()> {
    let t = Instant::now();
    let pres_bytes = read_file_bounded(path, MAX_MSG_BYTES)?;
    let presentation: Presentation = bincode_deserialize_bounded(&pres_bytes, MAX_MSG_BYTES)?;
    let VerifyingKey { alg, data } = presentation.verifying_key().clone();
    let notary_key = hex::encode(&data);
    if let Some(want) = expect_notary {
        if !want.eq_ignore_ascii_case(&notary_key) {
            bail!("signed by notary {notary_key}, expected {want}");
        }
    }
    let PresentationOutput {
        server_name,
        connection_info,
        transcript,
        ..
    } = presentation
        .verify(&CryptoProvider::default())
        .map_err(|e| anyhow!("verification failed: {e}"))?;
    let transcript = transcript.ok_or_else(|| anyhow!("presentation has no transcript"))?;
    let sent = transcript
        .sent_unsafe(transcript.len_sent())
        .unwrap_or_default();
    let recv = transcript
        .received_unsafe(transcript.len_received())
        .unwrap_or_default();
    let sent_authed = transcript.sent_authed().len();
    let recv_authed = transcript.received_authed().len();
    let body = recv
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| &recv[i + 4..])
        .unwrap_or(&[]);
    if let Some(out) = dump_body {
        std::fs::write(out, body)?;
    }
    let recv_text = String::from_utf8_lossy(&recv).replace('\0', "X");
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "verified": true,
            "notary_alg": alg.to_string(),
            "notary_public_key": notary_key,
            "server_name": server_name.map(|s| s.to_string()),
            "connection_time_unix": connection_info.time,
            "tls_version": format!("{:?}", connection_info.version),
            "sent_revealed_bytes": sent_authed, "sent_total_bytes": transcript.len_sent(),
            "recv_revealed_bytes": recv_authed, "recv_total_bytes": transcript.len_received(),
            "response_fully_revealed": recv_authed == transcript.len_received(),
            "response_body_sha256": hex::encode(Sha256::digest(body)),
            // Undisclosed bytes come back as zeros; a public evidence body should have none.
            "response_body_redacted": body.contains(&0u8),
            "request_revealed": String::from_utf8_lossy(&sent).replace('\0', "X"),
            "response_head": recv_text.split("\r\n\r\n").next().unwrap_or(""),
            "response_body_preview": String::from_utf8_lossy(&body[..body.len().min(240)]).replace('\0', "X"),
            "verify_ms": t.elapsed().as_millis(),
        }))?
    );
    Ok(())
}
