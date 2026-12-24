// echoic, a recursive DNS resolver.
// Copyright (C) IRQL_NOT_LESS_OR_EQUAL
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;

use rcgen::generate_simple_self_signed;

fn echoic() -> Command {
    Command::new(env!("CARGO_BIN_EXE_echoic"))
}

const TEST_DOH_LIMITS: &str = "{ max_connections = 8, max_concurrent_requests = 8 }";

fn start_server() -> (Child, u16) {
    start_server_with_listener("", TEST_DOH_LIMITS)
}

fn start_server_with_listener(listener_extra: &str, limits: &str) -> (Child, u16) {
    start_server_with_config(listener_extra, limits, 1024)
}

fn start_server_with_body_limit(max_doh_body: usize) -> (Child, u16) {
    start_server_with_config("", TEST_DOH_LIMITS, max_doh_body)
}

fn start_server_with_config(
    listener_extra: &str,
    limits: &str,
    max_doh_body: usize,
) -> (Child, u16) {
    let dir = tempfile::tempdir().expect("tempdir");
    let cert = generate_simple_self_signed(vec!["localhost".to_string()]).expect("cert");
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    std::fs::write(&cert_path, cert.cert.pem()).expect("write cert");
    std::fs::write(&key_path, cert.key_pair.serialize_pem()).expect("write key");

    let config_path = dir.path().join("echoic.toml");
    std::fs::write(
        &config_path,
        format!(
            r#"
[logging]
level = "info"

[dnssec]
enabled = false

[[tls]]
name = "public"
cert = "{}"
key = "{}"

[[listeners]]
name = "doh"
protocol = "doh"
address = "127.0.0.1:0"
tls = "public"
hostname = "localhost"
limits = {limits}
{listener_extra}

[server_limits]
max_doh_body = {max_doh_body}
max_doh_uri = 1024
query_timeout = "5s"
idle_timeout = "5s"
"#,
            cert_path.display(),
            key_path.display()
        ),
    )
    .expect("write config");

    let mut child = echoic()
        .args(["--config"])
        .arg(&config_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("run echoic");

    let stdout = child.stdout.take().expect("stdout");
    let (sender, receiver) = std::sync::mpsc::channel();
    thread::spawn(move || {
        use std::io::BufRead;
        for line in std::io::BufReader::new(stdout)
            .lines()
            .map_while(Result::ok)
        {
            let _ = sender.send(line);
        }
    });

    let mut port = None;
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        match receiver.recv_timeout(remaining) {
            Ok(line) if line.contains("listener started") => {
                if let Some(addr) = line
                    .split("\"address\":\"")
                    .nth(1)
                    .and_then(|rest| rest.split('"').next())
                    && let Ok(parsed) = addr.parse::<std::net::SocketAddr>()
                {
                    port = Some(parsed.port());
                    break;
                }
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    let port = port.expect("listener address");

    std::mem::forget(dir);
    (child, port)
}

fn stop(mut child: Child) {
    #[cfg(unix)]
    {
        let _ = Command::new("kill")
            .args(["-TERM", &child.id().to_string()])
            .status();
    }
    #[cfg(not(unix))]
    {
        let _ = child.kill();
    }
    let _ = child.wait();
}

#[tokio::test]
async fn static_routes_require_acl() {
    let (child, port) =
        start_server_with_listener(r#"acl = { allow = ["192.0.2.0/24"] }"#, TEST_DOH_LIMITS);
    let base = format!("https://localhost:{}", port);

    let mut cmd = Command::new("curl");
    cmd.arg("-sk")
        .arg("-o")
        .arg("/dev/null")
        .arg("-w")
        .arg("%{http_code}");
    cmd.arg("--resolve")
        .arg(format!("localhost:{}:127.0.0.1", port));
    cmd.arg("-H").arg("Host: localhost");
    cmd.arg(format!("{}/healthz", base));
    let output = cmd.output().expect("curl");
    let code: i32 = String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse()
        .unwrap();
    assert_eq!(code, 403);

    stop(child);
}

#[tokio::test]
async fn doh_http_endpoints() {
    let (child, port) = start_server();
    let base = format!("https://localhost:{}", port);

    let run = |path_and_args: &[&str]| -> (i32, String) {
        let mut cmd = Command::new("curl");
        cmd.arg("-sk")
            .arg("-o")
            .arg("/dev/null")
            .arg("-w")
            .arg("%{http_code}");
        cmd.arg("--resolve")
            .arg(format!("localhost:{}:127.0.0.1", port));
        for arg in path_and_args {
            cmd.arg(arg);
        }
        let output = cmd.output().expect("curl");
        let code = String::from_utf8_lossy(&output.stdout).to_string();
        let body = String::from_utf8_lossy(&output.stderr).to_string();
        (code.parse().unwrap_or(0), body)
    };

    // healthz
    let (code, _) = run(&[&format!("{}/healthz", base), "-H", "Host: localhost"]);
    assert_eq!(code, 200);

    // explicit non-default port in Host is accepted
    let (code, _) = run(&[
        &format!("{}/healthz", base),
        "-H",
        &format!("Host: localhost:{}", port),
    ]);
    assert_eq!(code, 200);

    // readyz
    let (code, _) = run(&[&format!("{}/readyz", base), "-H", "Host: localhost"]);
    assert_eq!(code, 200);

    // webroot fallback
    let mut cmd = Command::new("curl");
    cmd.arg("-sk")
        .arg("--resolve")
        .arg(format!("localhost:{}:127.0.0.1", port));
    cmd.arg("-H").arg("Host: localhost");
    cmd.arg(format!("{}/", base));
    let output = cmd.output().expect("curl");
    let body = String::from_utf8_lossy(&output.stdout);
    assert!(body.contains("Statistics"), "body: {}", body);

    // missing dns
    let (code, _) = run(&[&format!("{}/dns-query", base), "-H", "Host: localhost"]);
    assert_eq!(code, 400);

    // bad base64
    let (code, _) = run(&[
        &format!("{}/dns-query?dns=!!!", base),
        "-H",
        "Host: localhost",
    ]);
    assert_eq!(code, 400);

    // bad content type
    let mut cmd = Command::new("curl");
    cmd.arg("-sk")
        .arg("-o")
        .arg("/dev/null")
        .arg("-w")
        .arg("%{http_code}");
    cmd.arg("--resolve")
        .arg(format!("localhost:{}:127.0.0.1", port));
    cmd.arg("-H").arg("Host: localhost");
    cmd.arg("-H").arg("content-type: text/plain");
    cmd.arg("--data-binary").arg("x");
    cmd.arg(format!("{}/dns-query", base));
    let output = cmd.output().expect("curl");
    let code: i32 = String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse()
        .unwrap();
    assert_eq!(code, 415);

    // not found
    let (code, _) = run(&[&format!("{}/does-not-exist", base), "-H", "Host: localhost"]);
    assert_eq!(code, 404);

    // host mismatch
    let (code, _) = run(&[&format!("{}/healthz", base), "-H", "Host: example.com"]);
    assert_eq!(code, 400);

    stop(child);
}

fn start_server_with_web_root(html: &str, css: &str) -> (Child, u16) {
    let dir = tempfile::tempdir().expect("tempdir");
    let cert = generate_simple_self_signed(vec!["localhost".to_string()]).expect("cert");
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    std::fs::write(&cert_path, cert.cert.pem()).expect("write cert");
    std::fs::write(&key_path, cert.key_pair.serialize_pem()).expect("write key");

    let root = dir.path().join("webroot");
    std::fs::create_dir_all(root.join("assets")).expect("webroot assets");
    std::fs::create_dir_all(root.join(".well-known")).expect("webroot well-known");
    std::fs::create_dir_all(root.join("docs")).expect("webroot docs");
    std::fs::write(root.join("index.html"), html).expect("write html");
    std::fs::write(root.join("assets/landing.css"), css).expect("write css");
    std::fs::write(
        root.join(".well-known/security.txt"),
        "Contact: admin@example.com",
    )
    .expect("write security");
    std::fs::write(
        root.join("docs/index.html"),
        "<html><body>docs</body></html>",
    )
    .expect("write docs");

    let config_path = dir.path().join("echoic.toml");
    std::fs::write(
        &config_path,
        format!(
            r#"
[logging]
level = "info"

[dnssec]
enabled = false

[[tls]]
name = "public"
cert = "{}"
key = "{}"

[[listeners]]
name = "doh"
protocol = "doh"
address = "127.0.0.1:0"
tls = "public"
hostname = "localhost"
limits = {{ max_connections = 8, max_concurrent_requests = 8 }}

[server_limits]
max_doh_body = 1024
max_doh_uri = 1024
query_timeout = "5s"
idle_timeout = "5s"

[web]
root = "{}"
"#,
            cert_path.display(),
            key_path.display(),
            root.display()
        ),
    )
    .expect("write config");

    let mut child = echoic()
        .args(["--config"])
        .arg(&config_path)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("run echoic");

    let stdout = child.stdout.take().expect("stdout");
    let (sender, receiver) = std::sync::mpsc::channel();
    thread::spawn(move || {
        use std::io::BufRead;
        for line in std::io::BufReader::new(stdout)
            .lines()
            .map_while(Result::ok)
        {
            let _ = sender.send(line);
        }
    });

    let mut port = None;
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        match receiver.recv_timeout(remaining) {
            Ok(line) if line.contains("listener started") => {
                if let Some(addr) = line
                    .split("\"address\":\"")
                    .nth(1)
                    .and_then(|rest| rest.split('"').next())
                    && let Ok(parsed) = addr.parse::<std::net::SocketAddr>()
                {
                    port = Some(parsed.port());
                    break;
                }
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    let port = port.expect("listener address");

    std::mem::forget(dir);
    (child, port)
}

#[tokio::test]
async fn custom_web_root() {
    let (child, port) = start_server_with_web_root(
        "<!DOCTYPE html><html><body><h1>{{ hostname }}</h1><p>{{cache_hit_rate}}</p></body></html>",
        "body { color: rgb(1,2,3); }",
    );
    let base = format!("https://localhost:{}", port);

    let mut cmd = Command::new("curl");
    cmd.arg("-sk")
        .arg("--resolve")
        .arg(format!("localhost:{}:127.0.0.1", port));
    cmd.arg("-H").arg("Host: localhost");
    cmd.arg(format!("{}/", base));
    let output = cmd.output().expect("curl");
    let body = String::from_utf8_lossy(&output.stdout);
    assert!(body.contains("localhost"), "body: {}", body);
    assert!(body.contains("0.0%"), "body: {}", body);

    let mut cmd = Command::new("curl");
    cmd.arg("-sk")
        .arg("--resolve")
        .arg(format!("localhost:{}:127.0.0.1", port));
    cmd.arg("-H").arg("Host: localhost");
    cmd.arg(format!("{}/assets/landing.css", base));
    let output = cmd.output().expect("curl");
    let css = String::from_utf8_lossy(&output.stdout);
    assert!(css.contains("rgb(1,2,3)"), "css: {}", css);

    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve(
            "localhost",
            std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        )
        .build()
        .unwrap();
    let security = client
        .get(format!("{base}/.well-known/security.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(security.status(), reqwest::StatusCode::OK);
    assert_eq!(
        security.headers()["content-type"],
        "text/plain; charset=utf-8"
    );
    assert_eq!(security.text().await.unwrap(), "Contact: admin@example.com");
    for suffix in ["/docs", "/docs/"] {
        let docs = client.get(format!("{base}{suffix}")).send().await.unwrap();
        assert_eq!(docs.status(), reqwest::StatusCode::OK, "{suffix}");
        assert_eq!(docs.text().await.unwrap(), "<html><body>docs</body></html>");
    }
    let missing = client
        .get(format!("{base}/missing.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), reqwest::StatusCode::NOT_FOUND);
    let head = client
        .head(format!("{base}/assets/landing.css"))
        .send()
        .await
        .unwrap();
    assert_eq!(head.status(), reqwest::StatusCode::OK);
    assert_eq!(
        head.headers()["content-length"],
        "body { color: rgb(1,2,3); }".len().to_string()
    );
    assert_eq!(head.text().await.unwrap(), "");

    stop(child);
}

#[tokio::test]
async fn web_root_serves_304_and_rejects_writes() {
    let (child, port) = start_server_with_web_root(
        "<html><body>index</body></html>",
        "body { color: rgb(1,2,3); }",
    );
    let base = format!("https://localhost:{}", port);
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve(
            "localhost",
            std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        )
        .build()
        .unwrap();

    let css = client
        .get(format!("{base}/assets/landing.css"))
        .send()
        .await
        .unwrap();
    assert_eq!(css.status(), reqwest::StatusCode::OK);
    let etag = css.headers()["etag"].clone();
    let conditional = client
        .get(format!("{base}/assets/landing.css"))
        .header("if-none-match", &etag)
        .send()
        .await
        .unwrap();
    assert_eq!(conditional.status(), reqwest::StatusCode::NOT_MODIFIED);
    assert_eq!(conditional.text().await.unwrap(), "");

    let posted = client
        .post(format!("{base}/assets/landing.css"))
        .send()
        .await
        .unwrap();
    assert_eq!(posted.status(), reqwest::StatusCode::METHOD_NOT_ALLOWED);
    assert!(posted.headers()["allow"].to_str().unwrap().contains("HEAD"));

    let directory = client.get(format!("{base}/assets/")).send().await.unwrap();
    assert_eq!(directory.status(), reqwest::StatusCode::NOT_FOUND);

    let output = Command::new("curl")
        .arg("-sk")
        .arg("--path-as-is")
        .arg("-o")
        .arg("/dev/null")
        .arg("-w")
        .arg("%{http_code}")
        .arg("--resolve")
        .arg(format!("localhost:{}:127.0.0.1", port))
        .arg("-H")
        .arg("Host: localhost")
        .arg(format!("{base}/%2e%2e%2findex.html"))
        .output()
        .expect("curl traversal");
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "404");

    stop(child);
}

#[tokio::test]
async fn web_root_without_index_returns_404() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("webroot");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("file.txt"), "data").unwrap();
    let (child, port) = start_server_with_listener(
        &format!("[web]\nroot = '{}'", root.display()),
        TEST_DOH_LIMITS,
    );
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve(
            "localhost",
            std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        )
        .build()
        .unwrap();
    let index = client
        .get(format!("https://localhost:{port}/"))
        .send()
        .await
        .unwrap();
    assert_eq!(index.status(), reqwest::StatusCode::NOT_FOUND);
    let file = client
        .get(format!("https://localhost:{port}/file.txt"))
        .send()
        .await
        .unwrap();
    assert_eq!(file.status(), reqwest::StatusCode::OK);
    assert_eq!(file.text().await.unwrap(), "data");
    stop(child);
}

#[tokio::test]
async fn custom_content_security_policy_is_served() {
    let (child, port) = start_server_with_listener(
        "[web]\ncontent_security_policy = \"default-src 'self'\"",
        TEST_DOH_LIMITS,
    );
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve(
            "localhost",
            std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        )
        .build()
        .unwrap();
    let response = client
        .get(format!("https://localhost:{port}/"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(
        response.headers()["content-security-policy"],
        "default-src 'self'"
    );
    stop(child);
}

#[tokio::test]
async fn web_root_rejects_bad_host() {
    let (child, port) = start_server();
    let base = format!("https://localhost:{}", port);

    for path in ["/", "/assets/landing.css", "/.well-known/security.txt"] {
        let mut cmd = Command::new("curl");
        cmd.arg("-sk")
            .arg("-o")
            .arg("/dev/null")
            .arg("-w")
            .arg("%{http_code}");
        cmd.arg("--resolve")
            .arg(format!("localhost:{}:127.0.0.1", port));
        cmd.arg("-H").arg("Host: example.com");
        cmd.arg(format!("{}{}", base, path));
        let output = cmd.output().expect("curl");
        let code: i32 = String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse()
            .unwrap();
        assert_eq!(code, 400, "path {}", path);
    }

    stop(child);
}

#[tokio::test]
async fn host_is_compared_case_insensitively_and_ignores_ports() {
    let (child, port) = start_server();
    let base = format!("https://localhost:{}", port);

    for host in ["LOCALHOST", "localhost.", "localhost:443"] {
        let mut cmd = Command::new("curl");
        cmd.arg("-sk")
            .arg("-o")
            .arg("/dev/null")
            .arg("-w")
            .arg("%{http_code}");
        cmd.arg("--resolve")
            .arg(format!("localhost:{}:127.0.0.1", port));
        cmd.arg("-H").arg(format!("Host: {host}"));
        cmd.arg(format!("{}/healthz", base));
        let output = cmd.output().expect("curl");
        let code: i32 = String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse()
            .unwrap();
        assert_eq!(code, 200, "host {}", host);
    }

    stop(child);
}

#[tokio::test]
async fn unsupported_method_returns_405_with_allow() {
    let (child, port) = start_server();
    let base = format!("https://localhost:{}", port);

    let output = Command::new("curl")
        .arg("-sk")
        .arg("-D")
        .arg("-")
        .arg("-o")
        .arg("/dev/null")
        .arg("--resolve")
        .arg(format!("localhost:{}:127.0.0.1", port))
        .arg("-H")
        .arg("Host: localhost")
        .arg("-X")
        .arg("PATCH")
        .arg(format!("{}/dns-query", base))
        .output()
        .expect("curl");
    let headers = String::from_utf8_lossy(&output.stdout);
    assert!(headers.contains(" 405"), "headers: {headers}");
    let headers = headers.to_ascii_lowercase();
    assert!(headers.contains("allow: get"), "headers: {headers}");
    assert!(headers.contains("post"), "headers: {headers}");

    stop(child);
}

#[tokio::test]
async fn oversized_body_is_rejected_after_reading() {
    let (child, port) = start_server();
    let base = format!("https://localhost:{}", port);

    let output = Command::new("curl")
        .arg("-sk")
        .arg("-o")
        .arg("/dev/null")
        .arg("-w")
        .arg("%{http_code}")
        .arg("--resolve")
        .arg(format!("localhost:{}:127.0.0.1", port))
        .arg("-H")
        .arg("Host: localhost")
        .arg("-H")
        .arg("Content-Type: application/dns-message")
        .arg("--data-binary")
        .arg("x".repeat(2048))
        .arg(format!("{}/dns-query", base))
        .output()
        .expect("curl");
    let code: i32 = String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse()
        .unwrap();
    assert_eq!(code, 413);

    stop(child);
}

#[tokio::test]
async fn rejected_request_does_not_wait_for_body() {
    let (child, port) = start_server();

    let request = "POST /dns-query HTTP/1.1\r\nHost: example.com\r\nContent-Type: application/dns-message\r\nContent-Length: 100000\r\n\r\n".to_string();
    let response = tokio::time::timeout(
        Duration::from_secs(2),
        raw_tls_exchange(port, request.as_bytes()),
    )
    .await
    .expect("server responded before reading the body");
    let response = String::from_utf8_lossy(&response);
    assert!(response.starts_with("HTTP/1.1 400"), "response: {response}");

    stop(child);
}

#[tokio::test]
async fn accepted_post_body_has_a_deadline() {
    let (child, port) = start_server();
    let request = b"POST /dns-query HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/dns-message\r\nContent-Length: 100\r\n\r\nx";
    let response = tokio::time::timeout(Duration::from_secs(7), raw_tls_exchange(port, request))
        .await
        .unwrap();
    assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 408"));
    stop(child);
}

#[tokio::test]
async fn uri_limit_covers_all_parameters_before_decoding() {
    let (child, port) = start_server();
    let request = format!(
        "GET /dns-query?unused={} HTTP/1.1\r\nHost: localhost\r\n\r\n",
        "x".repeat(1100)
    );
    let response = raw_tls_exchange(port, request.as_bytes()).await;
    assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 414"));
    stop(child);
}

#[tokio::test]
async fn metrics_exposes_counters_and_available_capacity() {
    let (child, port) = start_server();
    let response = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve(
            "localhost",
            std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        )
        .build()
        .unwrap()
        .get(format!("https://localhost:{port}/metrics"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let body = response.text().await.unwrap();
    assert!(body.contains("echoic_requests_total 0"));
    assert!(body.contains("echoic_query_permits_available 2048"));
    assert!(body.contains("echoic_query_duration_seconds_count 0"));
    stop(child);
}

async fn wait_for_body(client: &reqwest::Client, url: &str, expected: &str) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let body = client.get(url).send().await.unwrap().text().await.unwrap();
        if body == expected {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "expected {expected:?} at {url}, last body {body:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn web_root_files_reload_without_a_signal() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("webroot");
    std::fs::create_dir(&root).unwrap();
    let html = root.join("index.html");
    std::fs::write(&html, "initial landing").unwrap();
    let (child, port) = start_server_with_listener(
        &format!("[web]\nroot = '{}'", root.display()),
        TEST_DOH_LIMITS,
    );
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve(
            "localhost",
            std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        )
        .build()
        .unwrap();
    let url = format!("https://localhost:{port}/");
    assert_eq!(
        client.get(&url).send().await.unwrap().text().await.unwrap(),
        "initial landing"
    );
    std::fs::write(&html, "updated landing").unwrap();
    wait_for_body(&client, &url, "updated landing").await;

    let well_known = root.join(".well-known");
    std::fs::create_dir(&well_known).unwrap();
    std::fs::write(well_known.join("security.txt"), "new policy").unwrap();
    wait_for_body(
        &client,
        &format!("https://localhost:{port}/.well-known/security.txt"),
        "new policy",
    )
    .await;

    std::fs::remove_file(&html).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let status = client.get(&url).send().await.unwrap().status();
        if status == reqwest::StatusCode::NOT_FOUND {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "deleted index still served"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    stop(child);
}

#[cfg(unix)]
#[tokio::test]
async fn web_root_replaced_directory_still_reloads() {
    let directory = tempfile::tempdir().unwrap();
    let version_one = directory.path().join("version-one");
    let version_two = directory.path().join("version-two");
    std::fs::create_dir_all(&version_one).unwrap();
    std::fs::create_dir_all(&version_two).unwrap();
    std::fs::write(version_one.join("index.html"), "version one").unwrap();
    std::fs::write(version_two.join("index.html"), "version two").unwrap();
    let current = directory.path().join("current");
    std::os::unix::fs::symlink(&version_one, &current).unwrap();
    let (child, port) = start_server_with_listener(
        &format!("[web]\nroot = '{}'", current.display()),
        TEST_DOH_LIMITS,
    );
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve(
            "localhost",
            std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        )
        .build()
        .unwrap();
    let url = format!("https://localhost:{port}/");
    assert_eq!(
        client.get(&url).send().await.unwrap().text().await.unwrap(),
        "version one"
    );

    let replacement = directory.path().join("current-next");
    std::os::unix::fs::symlink(&version_two, &replacement).unwrap();
    std::fs::rename(&replacement, &current).unwrap();
    wait_for_body(&client, &url, "version two").await;

    std::fs::write(version_two.join("index.html"), "version three").unwrap();
    wait_for_body(&client, &url, "version three").await;
    stop(child);
}

#[tokio::test]
async fn doh_rate_limits_return_429_before_reading_a_post_body_and_allow_recovery() {
    let (child, port) = start_server_with_listener(
        "",
        "{ qps = 1, burst = 1, max_connections = 8, max_concurrent_requests = 8 }",
    );
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve(
            "localhost",
            std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        )
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let url = format!("https://localhost:{port}/dns-query");
    assert_eq!(
        client.get(&url).send().await.unwrap().status(),
        reqwest::StatusCode::BAD_REQUEST
    );
    let request = b"POST /dns-query HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/dns-message\r\nContent-Length: 100\r\n\r\n";
    let response = tokio::time::timeout(Duration::from_secs(1), raw_tls_exchange(port, request))
        .await
        .unwrap();
    let response = String::from_utf8_lossy(&response).to_ascii_lowercase();
    assert!(response.starts_with("http/1.1 429"), "{response}");
    assert!(response.contains("retry-after: 1\r\n"));
    assert!(response.contains("cache-control: no-store\r\n"));
    let response = client.get(&url).send().await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::TOO_MANY_REQUESTS);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(
        client.get(&url).send().await.unwrap().status(),
        reqwest::StatusCode::BAD_REQUEST
    );
    stop(child);
}

#[tokio::test]
async fn doh_concurrency_exhaustion_returns_503() {
    use tokio::io::AsyncWriteExt;
    let (child, port) = start_server_with_listener(
        "",
        "{ qps=100, burst=100, max_connections=8, max_concurrent_requests=1 }",
    );
    let mut held = connect_tls(port).await;
    held.write_all(b"POST /dns-query HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/dns-message\r\nContent-Length: 100\r\n\r\nx").await.unwrap();
    held.flush().await.unwrap();
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .resolve(
            "localhost",
            std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        )
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    loop {
        let response = client
            .get(format!("https://localhost:{port}/dns-query"))
            .send()
            .await
            .unwrap();
        if response.status() == reqwest::StatusCode::SERVICE_UNAVAILABLE {
            assert!(response.headers().get("retry-after").is_none());
            break;
        }
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    drop(held);
    stop(child);
}

struct DohMockResolver;

#[async_trait::async_trait]
impl echoic::recursor::RecursiveResolver for DohMockResolver {
    async fn resolve(
        &self,
        query: hickory_server::proto::op::Query,
        _dnssec_ok: bool,
    ) -> Result<hickory_server::proto::op::Message, hickory_server::resolver::recursor::RecursorError>
    {
        let mut response = hickory_server::proto::op::Message::response(
            0,
            hickory_server::proto::op::OpCode::Query,
        );
        response.add_query(query.clone());
        response.add_answer(hickory_server::proto::rr::Record::from_rdata(
            query.name().clone(),
            60,
            hickory_server::proto::rr::RData::A(hickory_server::proto::rr::rdata::A::new(
                192, 0, 2, 10,
            )),
        ));
        Ok(response)
    }

    fn is_validating(&self) -> bool {
        false
    }
}

async fn start_doh_inprocess() -> echoic::listeners::ListenerRuntime {
    use arc_swap::ArcSwap;
    use std::sync::Arc;

    let cert = generate_simple_self_signed(vec!["localhost".to_string()]).expect("cert");
    let dir = tempfile::tempdir().expect("tempdir");
    let cert_path = dir.path().join("cert.pem");
    let key_path = dir.path().join("key.pem");
    std::fs::write(&cert_path, cert.cert.pem()).expect("write cert");
    std::fs::write(&key_path, cert.key_pair.serialize_pem()).expect("write key");
    std::mem::forget(dir);

    let tls_state = Arc::new(
        echoic::tls::TlsState::load(
            &cert_path,
            &key_path,
            echoic::config::Protocol::Doh,
            &echoic::config::SecurityConfig::default(),
        )
        .expect("tls"),
    );
    let config: echoic::config::Config = toml::from_str(
        r#"
[[listeners]]
name = "doh"
protocol = "doh"
address = "127.0.0.1:0"
tls = "public"
hostname = "localhost"
limits = { max_connections = 8, max_concurrent_requests = 8 }
"#,
    )
    .expect("config");
    let mut listener = config.listeners[0].clone();
    listener.tls = Some("public".to_string());

    let service = echoic::query::QueryService::new(
        echoic::recursor::RecursorHandle::new(Arc::new(DohMockResolver)),
        &listener,
        Arc::new(echoic::stats::Stats::default()),
        Arc::new(ArcSwap::from_pointee(Arc::new(
            tokio::sync::Semaphore::new(16),
        ))),
        &config.server_limits,
        &config.edns,
        &config.chain,
        config.policy.refuse_any,
        false,
        echoic::rpz::RpzPolicy::empty(),
    );

    echoic::doh::start_doh_listener(
        &listener,
        service,
        tls_state,
        echoic::doh::DohListenerParams {
            max_concurrent_requests: 8,
            max_doh_body: 65_535,
            max_doh_uri: 8_192,
            hostname: "localhost".to_string(),
            web: None,
            content_security_policy: std::sync::Arc::from(
                echoic::config::DEFAULT_CONTENT_SECURITY_POLICY,
            ),
            ready: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        },
    )
    .await
    .expect("start doh")
}

fn doh_query_bytes() -> Vec<u8> {
    use hickory_server::proto::op::Message;
    use hickory_server::proto::rr::{Name, RecordType};

    let mut message = Message::query();
    message.metadata.recursion_desired = true;
    message.add_query(hickory_server::proto::op::Query::query(
        Name::from_ascii("www.example.").expect("name"),
        RecordType::A,
    ));
    message.to_vec().expect("encode query")
}

fn assert_dns_answer(body: &[u8]) {
    use hickory_server::proto::op::ResponseCode;
    use hickory_server::proto::rr::RData;
    use std::net::Ipv4Addr;

    let response = hickory_server::proto::op::Message::from_vec(body).expect("decode dns response");
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(response.answers.iter().any(|record| {
        matches!(record.data, RData::A(address) if address.0 == Ipv4Addr::new(192, 0, 2, 10))
    }));
}

async fn raw_tls_http1_exchange(port: u16, request: &[u8]) -> Vec<u8> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let mut tls = connect_tls(port).await;
    tls.write_all(request).await.expect("write request");
    let mut response = Vec::new();
    let mut chunk = [0_u8; 1024];
    loop {
        let read = tokio::time::timeout(Duration::from_secs(3), tls.read(&mut chunk))
            .await
            .expect("read response");
        let read = read.expect("read response");
        if read == 0 {
            break;
        }
        response.extend_from_slice(&chunk[..read]);
    }
    response
}

fn split_http_response(raw: &[u8]) -> (String, &[u8]) {
    let separator = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("header terminator");
    (
        String::from_utf8_lossy(&raw[..separator]).into_owned(),
        &raw[separator + 4..],
    )
}

#[tokio::test]
async fn doh_resolves_valid_queries_over_http1_and_http2() {
    use base64::Engine;

    let runtime = start_doh_inprocess().await;
    let port = runtime.bound_address.port();
    let query_bytes = doh_query_bytes();

    // HTTP/1.1 POST.
    let mut request = format!(
        "POST /dns-query HTTP/1.1\r\nHost: localhost:{port}\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        query_bytes.len()
    )
    .into_bytes();
    request.extend_from_slice(&query_bytes);
    let raw = raw_tls_http1_exchange(port, &request).await;
    let (headers, body) = split_http_response(&raw);
    assert!(headers.starts_with("HTTP/1.1 200"), "headers: {headers}");
    assert!(
        headers
            .to_ascii_lowercase()
            .contains("application/dns-message")
    );
    assert_dns_answer(body);

    // HTTP/1.1 GET with unpadded base64url.
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&query_bytes);
    let request = format!(
        "GET /dns-query?dns={encoded} HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    let raw = raw_tls_http1_exchange(port, &request).await;
    let (headers, body) = split_http_response(&raw);
    assert!(headers.starts_with("HTTP/1.1 200"), "headers: {headers}");
    assert_dns_answer(body);

    // HTTP/2 POST through reqwest.
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .no_proxy()
        .resolve("localhost", runtime.bound_address)
        .build()
        .expect("client");
    let response = client
        .post(format!("https://localhost:{port}/dns-query"))
        .header("content-type", "application/dns-message")
        .body(query_bytes.clone())
        .send()
        .await
        .expect("http2 post");
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(
        response
            .headers()
            .get("content-type")
            .and_then(|value| value.to_str().ok()),
        Some("application/dns-message")
    );
    let body = response.bytes().await.expect("http2 body");
    assert_dns_answer(&body);

    runtime.token.cancel();
    let _ = runtime.task.await;
}

#[tokio::test]
async fn head_request_returns_405_without_consuming_rate_budget() {
    let (child, port) = start_server_with_listener(
        "",
        "{ max_connections = 8, max_concurrent_requests = 8, qps = 1, burst = 1 }",
    );
    let base = format!("https://localhost:{}", port);

    let output = Command::new("curl")
        .arg("-sk")
        .arg("-D")
        .arg("-")
        .arg("-o")
        .arg("/dev/null")
        .arg("--resolve")
        .arg(format!("localhost:{}:127.0.0.1", port))
        .arg("-H")
        .arg("Host: localhost")
        .arg("-X")
        .arg("HEAD")
        .arg(format!("{}/dns-query", base))
        .output()
        .expect("curl head");
    let headers = String::from_utf8_lossy(&output.stdout);
    assert!(headers.contains(" 405"), "headers: {headers}");
    assert!(
        headers.to_ascii_lowercase().contains("allow: get, post"),
        "headers: {headers}"
    );

    // The single burst token must still be available for an admitted GET.
    let output = Command::new("curl")
        .arg("-sk")
        .arg("-o")
        .arg("/dev/null")
        .arg("-w")
        .arg("%{http_code}")
        .arg("--resolve")
        .arg(format!("localhost:{}:127.0.0.1", port))
        .arg("-H")
        .arg("Host: localhost")
        .arg(format!("{}/dns-query?dns=!!!", base))
        .output()
        .expect("curl get");
    assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), "400");

    stop(child);
}

#[tokio::test]
async fn web_root_rate_limit_returns_429_after_burst() {
    let (child, port) = start_server_with_listener(
        "",
        "{ max_connections = 8, max_concurrent_requests = 8, qps = 1, burst = 1 }",
    );
    let base = format!("https://localhost:{}", port);

    for expected in ["200", "429"] {
        let output = Command::new("curl")
            .arg("-sk")
            .arg("-o")
            .arg("/dev/null")
            .arg("-w")
            .arg("%{http_code}")
            .arg("--resolve")
            .arg(format!("localhost:{}:127.0.0.1", port))
            .arg("-H")
            .arg("Host: localhost")
            .arg(format!("{base}/"))
            .output()
            .expect("curl webroot");
        assert_eq!(String::from_utf8_lossy(&output.stdout).trim(), expected);
    }

    stop(child);
}

#[tokio::test]
async fn post_body_larger_than_the_http_buffer_is_read_to_completion() {
    let (child, port) = start_server_with_body_limit(65_535);

    let mut request = format!(
        "POST /dns-query HTTP/1.1\r\nHost: localhost:{port}\r\nContent-Type: application/dns-message\r\nContent-Length: 32768\r\n\r\n"
    )
    .into_bytes();
    request.extend_from_slice(&vec![b'x'; 32_768]);
    let raw = raw_tls_exchange(port, &request).await;
    let headers = String::from_utf8_lossy(&raw);
    assert!(headers.starts_with("HTTP/1.1 400"), "headers: {headers}");

    stop(child);
}

async fn connect_tls(port: u16) -> tokio_rustls::client::TlsStream<tokio::net::TcpStream> {
    use std::sync::Arc;
    use tokio_rustls::TlsConnector;

    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(config));
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("tcp");
    let name = rustls::pki_types::ServerName::try_from("localhost").expect("name");
    connector.connect(name, tcp).await.expect("tls")
}

async fn raw_tls_exchange(port: u16, request: &[u8]) -> Vec<u8> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut tls = connect_tls(port).await;
    tls.write_all(request).await.expect("write request");
    let mut response = Vec::new();
    let mut chunk = [0_u8; 1024];
    loop {
        let read = tls.read(&mut chunk).await.expect("read response");
        if read == 0 {
            break;
        }
        response.extend_from_slice(&chunk[..read]);
        if response.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }
    response
}

#[derive(Debug)]
struct NoVerifier;

impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}
