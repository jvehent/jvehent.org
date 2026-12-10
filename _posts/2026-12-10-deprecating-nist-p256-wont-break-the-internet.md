---
layout: post
author: Julien Vehent
title: "Why deprecating NIST P-256 won't break the Internet (and the few places you actually need to fix)"
description: "Scanning 2 million domains and 1.6 million live TLS endpoints with netsec-observatory shows why deprecating NIST P-256 will have very limited impact on Internet security and availability—and the handful of CAs and certificates that actually need attention."
excerpt_separator: <!--more-->
---

<div class="post-audio-bar" data-rate="1.1" style="margin: 12px 0 20px 0; padding: 10px 14px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; display: flex; flex-wrap: wrap; align-items: center; gap: 10px;">
  <span class="post-audio-label" style="font-size: 0.9em; color: #334155;">Listen to this post (24 min):</span>
  <audio controls preload="metadata" src="/assets/2026-12-10-deprecating-nist-p256-wont-break-the-internet.mp3" style="flex: 1; min-width: 220px; height: 36px;"></audio>
  <div style="display: inline-flex; align-items: center; gap: 4px;" aria-label="Playback speed">
    <button type="button" data-speed="1" style="font-size: 12px; padding: 4px 8px; border-radius: 5px; border: 1px solid #cbd5e1; background: #ffffff; color: #334155; cursor: pointer;">1x</button>
    <button type="button" data-speed="1.1" style="font-size: 12px; padding: 4px 8px; border-radius: 5px; border: 1px solid #2563eb; background: #2563eb; color: #ffffff; cursor: pointer;">1.1x</button>
    <button type="button" data-speed="1.2" style="font-size: 12px; padding: 4px 8px; border-radius: 5px; border: 1px solid #cbd5e1; background: #ffffff; color: #334155; cursor: pointer;">1.2x</button>
    <button type="button" data-speed="1.5" style="font-size: 12px; padding: 4px 8px; border-radius: 5px; border: 1px solid #cbd5e1; background: #ffffff; color: #334155; cursor: pointer;">1.5x</button>
  </div>
  <script>
    (function() {
      var bars = document.querySelectorAll(".post-audio-bar");
      var bar = bars[bars.length - 1];
      if (!bar || bar.dataset.bound) return;
      bar.dataset.bound = "1";
      var audio = bar.querySelector("audio");
      var label = bar.querySelector(".post-audio-label");
      var btns = bar.querySelectorAll("button[data-speed]");
      function applySpeed(rate) {
        bar.dataset.rate = String(rate);
        audio.defaultPlaybackRate = rate;
        audio.playbackRate = rate;
        var baseSec = (audio.duration && isFinite(audio.duration)) ? audio.duration : 1607;
        if (label) label.textContent = "Listen to this post (" + Math.round((baseSec / rate) / 60) + " min):";
        btns.forEach(function(b) {
          var active = Math.abs(parseFloat(b.getAttribute("data-speed")) - rate) < 0.01;
          b.style.background = active ? "#2563eb" : "#ffffff";
          b.style.color = active ? "#ffffff" : "#334155";
          b.style.borderColor = active ? "#2563eb" : "#cbd5e1";
        });
      }
      btns.forEach(function(b) {
        b.addEventListener("click", function() {
          applySpeed(parseFloat(b.getAttribute("data-speed")));
        });
      });
      audio.addEventListener("loadedmetadata", function() {
        applySpeed(parseFloat(bar.dataset.rate || "1.1"));
      });
      audio.addEventListener("play", function() {
        var target = parseFloat(bar.dataset.rate || "1.1");
        if (Math.abs(audio.playbackRate - target) > 0.01) {
          audio.defaultPlaybackRate = target;
          audio.playbackRate = target;
        }
      });
      applySpeed(1.1);
    })();
  </script>
</div>

**tl;dr:** It's been a busy week in the world of cryptography, with advisories from the [NSA (PP-26-4956)](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF), [Anthropic](https://www.anthropic.com/news/joint-statement-cryptography) and [OpenAI](https://openai.com/index/joint-statement-post-quantum-cryptography/), and [Google Chrome's decision to stop trusting ECDSA P-256 Certificate Authority keys on March 15, 2027](https://blog.google/security/keeping-https-connections-safe-in-chrome/). On paper, NIST P-256 (`secp256r1`) is everywhere: across 2 million domains and 1.6 million live TLS endpoints I scanned this month with [netsec-observatory](https://github.com/jvehent/netsec-observatory), 90% of servers accept P-256 for key exchange and 49% of unique WebPKI subscriber certificates use ECDSA P-256 keys. In practice, however, deprecating P-256 will have very limited impact on Internet security and availability. On TLS key exchange, over 99% of P-256-capable servers automatically negotiate another forward-secret algorithm (ML-KEM, P-384, X25519, or DHE) the moment browsers drop `secp256r1` from `ClientHello`, leaving under 1% that hard-fail. On the WebPKI, 97% of Chrome's Root Store and 91% of active public Intermediate CAs—including all of [Let's Encrypt](https://letsencrypt.org/) (>50% of the Web)—are not on P-256, and 98% of P-256 certificates already auto-renew via ACME or AWS ACM. This isn't a worldwide panick, but a firedrill for cryptographic agility.

<!--more-->

---

Ten years ago, when we were rolling out modern TLS across Mozilla—work I wrote about in my [2016 analysis of 1.6 billion TLS connections to mozilla.org](https://j.vehent.org/blog/index.php?post/2016/08/04/TLS-stats-from-1.6-billion-connections-to-mozilla.org), Mozilla's [Server Side TLS guidelines](https://wiki.mozilla.org/Security/Server_Side_TLS), and the transport security chapter of [Securing DevOps](https://www.manning.com/books/securing-devops)—we spent years convincing operators to adopt elliptic-curve cryptography (ECDHE and ECDSA P-256) for forward secrecy and compact handshakes. P-256 was the modern default we were actively cheering on.

The first week of December 2026 turned that guidance upside down. First came [NSA Cybersecurity Advisory PP-26-4956](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF) ([press statement](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/)), instructing operators to accelerate post-quantum migration and inventory elliptic curves below P-384 ([as Filippo Valsorda quickly decoded](https://words.filippo.io/nsa-advisory/)). Days later, [Anthropic](https://www.anthropic.com/news/joint-statement-cryptography) and [OpenAI](https://openai.com/index/joint-statement-post-quantum-cryptography/) confirmed their unreleased models had independently uncovered latent mathematical weaknesses in classical Internet cryptography (while confirming NIST's post-quantum standards like [FIPS 203 ML-KEM](https://csrc.nist.gov/pubs/fips/203/final) are unaffected), and [Chrome announced](https://blog.google/security/keeping-https-connections-safe-in-chrome/) ([CCADB notice](https://groups.google.com/a/ccadb.org/g/public/c/E4M_IG6VT_o)) that starting March 15, 2027 (Chrome 164+), it will block any website whose certificate chain contains an ECDSA P-256 CA key. To replace speculation with empirical numbers, I scanned 2 million domains (1.6 million live TLS endpoints) using a newly rebuilt open-source scanner, [netsec-observatory](https://github.com/jvehent/netsec-observatory) (see the Methodology section at the end of this post for how the tool was built and how to query the raw dataset yourself in [Google Colab](https://colab.research.google.com/github/jvehent/netsec-observatory/blob/main/notebooks/explore_dec2026_2m_dataset.ipynb) or [Hugging Face](https://huggingface.co/datasets/jvehent/netsec-observatory-dec2026)).

# Browsers just negotiate something else

At first glance, P-256 key-exchange numbers look alarming: 90% (1.4 million) of active TLS servers accept `secp256r1`, and about 106,000 enterprise servers (7%)—including 83% of F5 BIG-IP appliances, 43% of AWS ELB/ALB listeners, 35% of Azure Application Gateways, and 20% of Microsoft IIS hosts—actively prefer raw `secp256r1` as their top default group today.

In practice, that has almost zero forward-looking security or availability impact. In TLS 1.2 and TLS 1.3, key-exchange group negotiation is strictly client-gated: a server cannot pick `secp256r1` unless the browser advertises `secp256r1` in `ClientHello.supported_groups`. Because `netsecobs` enumerates every group and cipher each server accepts (8.4 million group rows and 13 million cipher rows), we can simulate what happens across all 1.6 million TLS endpoints on the day browsers simply delete `secp256r1` from `ClientHello`:

| Layer / Scenario Across 1.6M Active TLS Endpoints | Host Count | Practical Reality When Browsers Act |
| --- | --- | --- |
| Nominal: Server supports `secp256r1` (P-256) key exchange | 1.4M (90%) | Over 99% (1.4M hosts) automatically fall back to ML-KEM (53%), P-384/P-521 (34%), X25519 (2%), or DHE (under 1%) |
| Nominal: Server prefers `secp256r1` first (F5, AWS ALB, IIS) | 106,000 (7%) | 91% (over 99% on F5 and AWS ALB) automatically switch to P-384 or DHE with zero server changes |
| Actual KEX Breakage: Strict P-256-only servers | 6,500 (under 1%) | Hard TLS handshake failure (plus 3,600 hosts that downgrade to non-forward-secret TLS 1.2 static RSA) |
| WebPKI CA Ban: Chains to an ECDSA P-256 CA (Mar 15, 2027) | 250,000 (16%) | 99% (248,000) are 90-day ACME certificates (96% Google Trust Services WE1/WE2); 3,000 expire on or after Mar 15, 2027 |
| Single-Cert P-256 Sites (No Dual RSA Backup Certificate) | 500,000 (32%) | 98% (490,000) already auto-renew via ACME or AWS ACM; only about 10,000 (under 1%) require manual renewal |

![Figure 1 — Nominal P-256 Presence vs. True Non-Negotiable Practical Impact Across 1.6M Active TLS Endpoints](/img/2026-12-10-p256-practical-impact-tiers.png)
Figure 1 — Nominal P-256 presence vs. true non-negotiable practical impact across 1.6 million active TLS endpoints.

Over 99% of those F5 BIG-IP and AWS ALB listeners already have `secp384r1` (P-384) enabled right behind `secp256r1`. The moment browsers stop offering P-256, over 99% of the Internet keeps humming without a single sysadmin touching a load balancer. Only about 6,500 legacy servers (under 1%) exclusively implement `secp256r1` and hard-fail, alongside 3,600 servers that lose forward secrecy by falling back to static RSA.

# Most CAs don't use P-256 in their roots

Unlike key exchange, browsers cannot easily negotiate around an ECDSA P-256 certificate: probing ECDSA P-256 servers for parallel TLS 1.2 RSA cipher support shows that 78% (500,000 hosts) are single-certificate deployments with no dual RSA backup certificate installed.

Here again, though, the CA ecosystem is in much better shape than the headlines imply:

- Browser root stores are 97% free of P-256: out of 95 roots in the Chrome Root Store and 113 server-authentication roots in Mozilla Firefox's NSS store, only 3 Root CAs use ECDSA P-256—and they are the exact same three roots in both browsers (Amazon Root CA 3, GlobalSign ECC Root CA - R4, and Hungary's Microsec e-Szigno Root CA 2017).
- [Let's Encrypt](https://letsencrypt.org/) (serving 50% of live hosts) keyed both ISRG Root X2 and its active YE1 and YE2 ECDSA intermediates with ECDSA P-384, meaning zero Let's Encrypt chains are blocked by Chrome on March 15, 2027. Across all 518 active public Intermediate CAs observed in the scan, 473 (91%) already use RSA or P-384.
- Among the 500,000 single-certificate P-256 endpoints (99% of all 430,000 unique P-256 leaf certificates), 98% (490,000 hosts) already run automated 90-day ACME DV or AWS ACM renewal pipelines. Once ACME clients (Certbot, Caddy, `acme.sh`, `lego`) switch their local CSR default to `secp384r1` or `rsa3072`, 98% of P-256 subscriber leaves will rotate off P-256 unattended inside 60 days—leaving about 10,000 non-ACME commercial and enterprise endpoints (under 1% of the TLS Internet) that require manual CSR rotation.

![Figure 2 — ACME/ACM Auto-Renewability of Single-Cert P-256 Hosts & P-256 Penetration Across WebPKI Layers](/img/2026-12-10-p256-acme-and-ca-hierarchy.png)
Figure 2 — 98% ACME/ACM auto-renewability of single-certificate P-256 hosts and P-256 penetration across WebPKI layers.

## The handful of CAs exposed to Chrome's March 15, 2027 deadline (45 public intermediates, 250,000 hosts)

The 45 active public ECDSA P-256 intermediates (9% of active public intermediates, spanning 17 CA organizations) account for 250,000 live endpoints—and 99% of those hosts already terminate at an existing P-384 Root CA, so CAs can spin up sibling P-384 or RSA intermediates immediately without waiting years for root-program inclusion:

1. **Google Trust Services WE1 and WE2.** Serving 241,000 hosts (96% of the entire blast radius), WE1 (239,000 hosts) and WE2 (1,700 hosts) power Cloudflare Universal SSL and Google Cloud automated certificates (29% of the Top 1 million). Every WE1 and WE2 certificate in the scan is a 90-day ACME certificate under the P-384 root GTS Root R4, so Google and Cloudflare switching default issuance to WR1 (RSA) or a P-384 GTS intermediate fixes 241,000 sites automatically. Watch the calendar, though: 90 days before March 15, 2027 is December 15, 2026, and standard 60-day ACME renewals mean WE1 issuance must stop well before January 14, 2027.
2. **Sectigo E36/E40 and resellers.** Anchored under the P-384 Sectigo Root E46 (6,600 hosts total), this group includes ZeroSSL ECC DV SSL CA 2 (3,800 hosts on 90-day ACME), Sectigo OV/DV/EV E36 and E40 (2,600 hosts, of which 1,500 already expire on or after March 15, 2027), plus 14 branded reseller intermediates (cPanel, InCommon OV, SSL2BUY, GoGetSSL, FujiSSL, CSC, Alpiro, sslTrus, TrustSign, and EU QWAC E39). Coordinating cutovers across 14 white-label partners—and manually re-issuing those 1,500 long-lived E36 enterprise certificates—is the trickiest operational coordination challenge before March.
3. **Amazon ACM ECDSA 256.** Spanning 1,200 hosts across 14 intermediate shards, nearly all of these chain to the P-256 root Amazon Root CA 3, and about 900 expire on or after March 15, 2027. AWS already operates Amazon Root CA 4 (P-384) and Root CA 1 (RSA), so long-lived ACM ECDSA 256 certificates need to be re-issued onto those hierarchies before March 15.
4. **Smaller regional and enterprise CAs.** SSL.com Cloudflare TLS Issuing ECC CA 3 and 4 (1,000 hosts, 72 expiring after March 15), Microsec e-Szigno OV (190 hosts, 57 expiring after March 15), Internet2 InCommon ECC Server CA 2 (150 US university hosts), Apple Public Server ECC CA 1 (55 hosts), and DigiCert RapidSSL TLS ECC CA G1 (5 hosts).

To make the full three-tier trust topology easy to explore, the interactive visualization below maps all 1.6 million certificate-bearing TLS endpoints from Tier 1 (Root CAs) through Tier 2 (Intermediate CAs) down to Tier 3 (Subscriber Leaf Certificates), highlighting the 250,000 chains blocked by Chrome on March 15, 2027 in red and the 400,000 P-256 leaf endpoints under unaffected CAs in amber and orange. Click or hover any node to trace its trust cone, toggle filters, or switch to the rotatable 3D view:

<div style="margin: 18px 0;">
  <iframe id="wpki-p256-embed" src="/assets/2026-12-10-webpki-p256-graph.html?embed=1" title="Interactive Three-Tier WebPKI NIST P-256 Deprecation Impact Graph" width="100%" height="940" loading="lazy" style="border: 1px solid #e2e8f0; border-radius: 10px; display: block; width: 100%; background: #f8fafc;"></iframe>
  <noscript>
    <img src="/img/2026-12-10-webpki-p256-hierarchy-graph.png" alt="Figure 3 — Three-Tier WebPKI Trust Graph Highlighting ECDSA P-256 Deprecation Exposure" />
  </noscript>
</div>
<script>
  window.addEventListener("message", function(e) {
    if (e && e.data && e.data.type === "wpki-iframe-height" && typeof e.data.height === "number") {
      var el = document.getElementById("wpki-p256-embed");
      if (el) el.style.height = (e.data.height + 8) + "px";
    }
  });
</script>

Figure 3 — Interactive three-tier WebPKI trust graph (Root CAs → Intermediate CAs → Subscriber Leaf Certificates) highlighting ECDSA P-256 deprecation exposure ([open full-screen interactive view](/assets/2026-12-10-webpki-p256-graph.html) · [static high-DPI PNG](/img/2026-12-10-webpki-p256-hierarchy-graph.png) · [Colab Part 7.10 SQL + D3 source](https://colab.research.google.com/github/jvehent/netsec-observatory/blob/main/notebooks/explore_dec2026_2m_dataset.ipynb)).

# High risk areas to monitor

While the broader Internet is insulated, four narrow, high-impact blind spots deserve immediate attention:

1. **Certificates expiring after March 15, 2027.** About 3,000 certificates chaining to a P-256 CA already have validity dates past Chrome's cutoff. Notably, 2,400 live endpoints in the scan (650 expiring on or after March 15, 2027) generated an RSA or ECDSA P-384 server key, yet were signed by an ECDSA P-256 intermediate CA. If you only audit your own `.key` or CSR files without checking every intermediate in your served chain, Chrome 164 will still block you on March 15.
2. **All 256-bit curves and enterprise subdomain HNDL.** The NSA advisory excludes all sub-384 curves (X25519 alongside P-256). If browsers ever had to drop both `secp256r1` and `x25519` simultaneously, key-exchange failures would jump from under 1% (6,500 servers) to 6% (97,000 servers). And while CDN-fronted websites sit at 64% ML-KEM adoption, 74% of VPN gateways and 69% of mail servers discovered in certificate SANs still negotiate classical ECDHE (18% of VPNs on P-256)—exposing recorded employee VPN and email traffic to retroactive harvest-now-decrypt-later decryption, compounded by 840 stateful firewalls that actively drop two-packet ML-KEM `ClientHello` messages.
3. **Missing intermediates during CA rotation.** About 6,700 live servers omit their intermediate CA on the wire today, surviving only via Chrome AIA fetching or Firefox's CCADB Preloaded Intermediate cache (about 900 already fail in Firefox). As 45 P-256 intermediates rotate to new P-384 intermediates this winter, servers configured with `cert.pem` instead of `fullchain.pem`—or hardcoding an old `chain.pem`—will break in Firefox, `curl`, and API clients before preload lists catch up.
4. **Certificate Transparency log keys.** Every single CT log (89 of 89, or 100%) in Chrome's `ct_log_list.json` uses an ECDSA P-256 key to sign SCTs (covering 98% of TLS hosts). Browsers cannot fall back to another SCT signature algorithm without disabling CT enforcement, meaning an attacker capable of breaking P-256 CT log keys could forge offline SCTs to hide a rogue or coerced CA certificate from public CT monitors. That explains why Chrome is fast-tracking hash-based [Merkle Tree Certificates (MTCs)](https://datatracker.ietf.org/wg/plants/about/) in early 2027.

# How to test

1. **Query your domain in Colab** Open [Part 7.9 (`audit_p256_exposure`) in the Google Colab notebook](https://colab.research.google.com/github/jvehent/netsec-observatory/blob/main/notebooks/explore_dec2026_2m_dataset.ipynb) and replace `"mozilla.org"` with your apex domain to check whether any of your public subdomains chain to a March 2027 distrusted P-256 CA, lack dual-certificate fallback, or run P-256-only key exchange.
2. **Scan your endpoints with `netsecobs`.** Follow the [single-machine Linux quickstart in the `netsec-observatory` README](https://github.com/jvehent/netsec-observatory#running-the-entire-service-on-a-single-linux-machine) to inspect your full wire certificate chain, enumerated groups, dual-browser trust verdicts, and firewall PQC intolerance—or enforce readiness in CI/CD with `--assert`:

   ```bash
   git clone https://github.com/jvehent/netsec-observatory.git
   cd netsec-observatory && make build

   # Full wire-level scan + Chrome/Firefox chain & PQC readiness check (exits 2 on policy failure)
   ./bin/netsecobs scan --assert pqc-hybrid vpn.yourdomain.com
   ```

3. **Re-issue affected long-lived certificates.** Force-renew any Sectigo E36/E40, AWS ACM ECDSA 256 (Root CA 3), SSL.com, or Microsec certificate expiring on or after March 15, 2027 onto ECDSA P-384 (Amazon Root CA 4 or Sectigo P-384) or RSA-3072/RSA-2048 before Chrome 164 ships, always deploy `fullchain.pem`, and delete any SPKI or DANE TLSA pins tied to WE1 or Amazon Root CA 3.
4. **Update your ACME client key default.** Because Certbot and `acme.sh` persist the initial enrollment curve across renewals, pass `--elliptic-curve secp384r1` (or `--rsa-key-size 3072`) in Certbot, `key_type p384` in Caddy, `--key-type ec384` in `lego`, or `--keylength ec-384` in `acme.sh` so your single-certificate origins rotate automatically on their next 60-day cycle.
5. **Enable `X25519MLKEM768` and `secp384r1` on load balancers and VPNs.** Even though over 99% of F5 BIG-IP and AWS ALB listeners will survive a future browser drop of P-256, turning on TLS 1.3 with ML-KEM (and placing P-384 ahead of P-256 for TLS 1.2) stops passive harvest-now-decrypt-later collection on your highest-value gateways today and clears out the sub-1% tail of P-256-only origins.

---

# Methodology: rebuilding the TLS microscope, scanning 2 million domains, and querying the open dataset

## From `cipherscan` and `tls-observatory` to `netsec-observatory`

A decade ago, measuring Internet-wide TLS meant stitching together two projects I built at Mozilla: [cipherscan](https://github.com/mozilla/cipherscan), a Bash wrapper around a custom-compiled legacy OpenSSL binary with dangerous, export-grade, and deprecated cipher suites deliberately re-enabled so it could detect everything a server still accepted, and [TLS Observatory](https://github.com/mozilla/tls-observatory), a Go and PostgreSQL cloud service that scanned websites and evaluated their X.509 certificate chains.

By 2026, neither codebase can answer the questions raised by P-256 deprecation and post-quantum migration. Modern cryptographic libraries rightly strip out SSLv2, SSLv3, RC4, 3DES, export ciphers, and static RSA—making standard TLS stacks blind to legacy fallback behavior—while TLS 1.3 post-quantum hybrids (`X25519MLKEM768`), QUIC/HTTP/3, mandatory Certificate Transparency (SCTs), CA/B Forum SC-081 200-day validity limits, and diverging Chrome vs. Firefox root and intermediate policies completely reshaped WebPKI validation. I also wanted a local-first architecture that runs on a single Linux host (or small remote agents over Tailscale) backed by sharded SQLite databases rather than a costly cloud deployment.

I rebuilt both tools (or rather Google Antigravity did) from the ground up into [netsec-observatory](https://github.com/jvehent/netsec-observatory) (`netsecobs`), a single static, pure-Go scanner and orchestrator designed around two engines:

- **Wire-level SSL/TLS and PQC prober.** Speaks raw SSL/TLS record and handshake frames (SSLv2 through TLS 1.3) without linking against OpenSSL. For every live endpoint, it enumerates all 361 IANA cipher suites, server-vs.-client cipher preference, finite-field DHE prime sizes, all ECDHE and NIST FIPS 203 ML-KEM key-exchange groups (8.4 million group rows and 13 million cipher rows in this scan), and stateful firewall ML-KEM `ClientHello` intolerance.
- **Multi-persona WebPKI collector and dual-browser trust simulator.** Performs full handshakes across multiple client personas—including `default`, `rsa-only` (which reveals whether an ECDSA P-256 server also has a parallel RSA fallback certificate installed), `ecdsa-only`, and `no-sni`—alongside QUIC/HTTP/3, DNS (CAA, HTTPS/SVCB, ECH, TLSA), and HTTP/HSTS probes. It cryptographically verifies RFC 6962 SCT signatures against all 89 CT logs, runs `zlint` CA/B Forum checks, and simulates both Google Chrome and Mozilla Firefox trust stores (AIA chasing vs. CCADB preloaded intermediates, SC-081 validity caps, and root distrust rules). Every raw wire certificate chain (`raw_chain_pem` and `raw_wire_cert_msg`) is archived verbatim in local SQLite shards so new browser policies—such as Chrome's March 2027 P-256 CA rule—can be replayed offline across millions of chains in seconds without rescanning.

## How the 2-million-domain dataset was collected

The dataset was compiled between December 3-9 by `netsec-orchestrator` and polite, rate-limited `netsec-agent` workers:

1. **Campaign 1 — Tranco Top 1 million domains.** On December 3–4, 2026, it scanned the full [Tranco](https://tranco-list.eu/) Top 1 million global domain list, completing TLS enumeration against 750,000 active TLS endpoints (250,000 domains were parked, NXDOMAIN, or had no listener on TCP port 443).
2. **Campaign 2 — Certificate SAN subdomain expansion.** On December 4–9, 2026, because top-ranked apex domains are heavily concentrated behind major CDNs, it extracted every non-wildcard hostname and subdomain from the SubjectAltName (SAN) extensions of all X.509 certificates observed in Campaign 1, deduplicated them against the Tranco Top 1 million, and scanned an additional 1 million net-new certificate-discovered organizational hostnames. That second pass reached 830,000 additional active TLS endpoints—exposing direct-to-origin enterprise VPN gateways, mail servers, SSO portals, regional APIs, and internal-facing subdomains that apex-only scans miss.

Across both campaigns, the corpus spans 2 million unique scanned domains, 1.6 million live TLS endpoints, and 900,000 unique X.509 certificates (35 million normalized telemetry rows in total).

## Querying the raw dataset yourself on Hugging Face and Google Colab

To make every number in this post reproducible—and let researchers, CA operators, and defenders run their own slices—we exported and sanitized the 45 GB raw SQLite scan archive into 469 MB across 7 Zstandard-compressed Apache Parquet tables (`domains`, `certificates`, `cert_sans`, `cert_scts`, `scan_groups`, `scan_ciphers`, and `scan_findings` — 35 million rows in total), hosted publicly on Hugging Face:

- **Interactive Google Colab notebook.** Open [`explore_dec2026_2m_dataset.ipynb` in Google Colab](https://colab.research.google.com/github/jvehent/netsec-observatory/blob/main/notebooks/explore_dec2026_2m_dataset.ipynb). Because DuckDB streams only the specific Parquet columns and row groups required by each SQL query over HTTPS Range requests, queries across all 2 million domains finish in 1 to 5 seconds directly in your browser. The notebook starts with simple `COUNT(*)` and schema walk-throughs (Parts 1–6), includes every P-256 key-exchange fallback, ACME auto-renewal, and Root/Intermediate CA query from this article (Part 7), provides a one-line `audit_p256_exposure("yourdomain.com")` domain checker (Part 7.9), and renders the interactive 2D D3.js and 3D WebPKI trust graph (Part 7.10).
- **Hugging Face Parquet dataset.** All 7 Parquet files are hosted at [`jvehent/netsec-observatory-dec2026`](https://huggingface.co/datasets/jvehent/netsec-observatory-dec2026). You can download them locally for offline analysis or query all 35 million rows directly over HTTPS from local [DuckDB](https://duckdb.org/), Polars, or Python with zero upfront download:

```sql
-- Run locally in `duckdb` over HTTPS Range requests (no 45 GB database download needed):
INSTALL httpfs; LOAD httpfs;
SELECT cert_key_alg, cert_issuer_org, COUNT(*) AS active_hosts
FROM read_parquet('https://huggingface.co/datasets/jvehent/netsec-observatory-dec2026/resolve/main/data/domains.parquet')
WHERE has_tls
GROUP BY 1, 2
ORDER BY active_hosts DESC
LIMIT 15;
```
