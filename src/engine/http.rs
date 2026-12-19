use std::time::Duration;

const MAX_BODY: usize = 64 * 1024;

pub fn client_with_timeout(secs: u64) -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .user_agent(concat!("zonavar/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(secs))
        .redirect(reqwest::redirect::Policy::limited(5))
        .danger_accept_invalid_certs(true)
        .build()
}

pub fn enum_client() -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .user_agent(concat!("zonavar/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()
}

pub async fn fetch_body(client: &reqwest::Client, host: &str) -> Result<String, String> {
    let mut last_err = String::new();
    for scheme in ["https", "http"] {
        match fetch_one(client, &format!("{scheme}://{host}/")).await {
            Ok(body) => return Ok(body),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

async fn fetch_one(client: &reqwest::Client, url: &str) -> Result<String, String> {
    let mut resp = client.get(url).send().await.map_err(|e| e.to_string())?;
    let mut buf: Vec<u8> = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        buf.extend_from_slice(&chunk);
        if buf.len() >= MAX_BODY {
            buf.truncate(MAX_BODY);
            break;
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}
