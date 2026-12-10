//! Coverage-guided fuzz target for `silica-tls`: record header/AEAD decoding,
//! X.509 DER/PEM certificate parsing, and TLS 1.3 ClientConn/ServerConn
//! handshake message parsing. Nothing may panic or overflow on arbitrary bytes.
#![no_main]

use libfuzzer_sys::fuzz_target;
use silica_tls::hkdf::TrafficKeys;
use silica_tls::record::{self, MAX_CIPHERTEXT, RECORD_HEADER_LEN, RecordCipher};
use silica_tls::{CertParams, Certificate, ClientConfig, ClientConn, ServerConfig, ServerConn, TrustAnchors, build_ed25519_cert};

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }

    // 1. Record header parsing and AEAD record decryption.
    if let Ok(Some(hdr)) = record::parse_record_header(data, MAX_CIPHERTEXT) {
        let mut cipher = RecordCipher::new(&TrafficKeys { key: [0x5a; 32], iv: [0x3c; 12] });
        let body = &data[RECORD_HEADER_LEN..];
        let _ = cipher.decrypt(hdr.raw, body);
    }

    // 2. X.509 strict DER & PEM certificate parsing and TrustAnchors verification.
    let _ = Certificate::from_der(data);
    let _ = TrustAnchors::from_der(data);
    let _ = TrustAnchors::from_pem(data);
    let _ = TrustAnchors::new().verify_chain(&[data.to_vec()], "example.com", 1_767_225_600);

    // 3. ClientConn handshake / ServerHello parsing on arbitrary wire bytes.
    let cfg = ClientConfig {
        server_name: String::from("fuzz.silica.test"),
        alpn: vec![b"http/1.1".to_vec()],
        trust_anchors: TrustAnchors::new(),
        now_secs: 1_767_225_600,
    };
    if let Ok(mut client) = ClientConn::new(cfg, [0x11; 32], [0x22; 32]) {
        let _ = client.take_outgoing();
        let _ = client.feed(data);
    }

    // 4. ServerConn handshake / ClientHello parsing on arbitrary wire bytes.
    let seed = [0x77u8; 32];
    let dummy_cert = build_ed25519_cert(
        &CertParams {
            serial: 1,
            issuer_cn: "Fuzz",
            subject_cn: "Fuzz",
            not_before: "250101000000Z",
            not_after: "300101000000Z",
            subject_public_key: [0u8; 32],
            is_ca: false,
            san_dns: &["fuzz.silica.test"],
            san_ips: &[],
        },
        &seed,
    );
    let s_cfg = ServerConfig { cert_chain_der: vec![dummy_cert], ed25519_seed: seed, alpn: vec![b"http/1.1".to_vec()] };
    if let Ok(mut server) = ServerConn::new(s_cfg, [0x33; 32], [0x44; 32]) {
        let _ = server.feed(data);
    }
});
