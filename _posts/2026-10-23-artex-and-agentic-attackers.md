---
layout: post
author: Julien Vehent
title: Agentic attackers are ramping up without frontier models
excerpt_separator: <!--more-->
---

**tl;dr:** The recent ARTEX campaigns didn't rely on frontier models or zero-day exploits. They paired an open-source orchestration framework written in Go with mid-tier, open-weight models to automate classic living-off-the-land (LOTL) and API abuse techniques at scale. When attackers run open-weight models on their own infrastructure, vendor account takedowns no longer work as a control. Defenders need to focus on non-human identity management, strict server-side authorization, and probabilistic correlation across multiple signals.

<!--more-->

# **What happened**

ARTEX is an [open-source, multi-agent penetration testing system](https://securityaffairs.com/200661/hacking/ai-driven-tool-artex-used-in-attacks-against-south-korean-banks.html) written in Go and released in July 2026\. Its agents execute a full penetration test from reconnaissance through exfiltration with minimal human involvement. Importantly, it's an orchestration layer, not a model: it simply drives whichever LLM you point it at.

Between late September and early October, seven South Korean financial institutions disclosed breaches. [ThreatBook's compilation](https://threatbook.io/blog/artex-attacks-south-korean-financial-institutions) of the Korean reporting describes attackers finding endpoints that returned sensitive fields, substituting business identifiers to enumerate valid records, and repeating the queries in bulk. [CrowdStrike](https://www.crowdstrike.com/en-us/blog/unknown-threat-actor-uses-artex-to-target-south-korean-finance/) recovered ARTEX configuration files and session histories from the operators' own infrastructure, which is how the tooling was identified.

Then, on October 21, Microsoft [reported](https://www.microsoft.com/en-us/security/blog/2026/10/21/storm-0940-uses-artex-agentic-ai-connectwise-supply-chain-compromise/) that Storm-0940, a China-state-aligned actor, used ARTEX in a supply chain compromise of a ConnectWise multi-tenant application. The agents authenticated into customer tenants as a trusted application, with no interactive sign-in required. Microsoft recorded several cases where the actors gained privileged cloud access in under three hours from initial targeting.

From a security engineering perspective, two things stand out. First, the techniques aren't new: password spraying, OAuth application abuse, Graph reconnaissance, and bulk secret reads. Second, the entry points in Korea were a loan-progress inquiry service and an employee mobile work-support system—classic broken object-level authorization (IDOR) flaws we've been writing findings about for twenty years.

# **Open Weights models are not controllable**

The ARTEX operators ran [DeepSeek v4.1-flash](https://news.sbs.co.kr/amp/news.amp?news_id=N1008787202) as their primary backend, with GLM-5.3 and Grok 4.6 in supporting roles. For defenders, that architecture choice is the most important takeaway from these incidents.

Nearly every AI disruption story we've celebrated since 2024 depended on the model being hosted by a provider willing to turn it off. [Microsoft and OpenAI disabled accounts belonging to five state-affiliated actors](https://www.microsoft.com/en-us/security/blog/2024/02/14/staying-ahead-of-threat-actors-in-the-age-of-ai/) in February 2024\. [OpenAI reported disrupting more than forty malicious networks](https://openai.com/index/disrupting-malicious-ai-uses) by October 2025\. [Anthropic detected and shut down a Chinese state-sponsored campaign](https://www.anthropic.com/news/disrupting-AI-espionage) that had run roughly 80 to 90 percent autonomously. Those are real wins, but they also highlight a control that only exists while the attacker chooses to be a customer.

Open weights remove that dependency entirely. There's no account to suspend, no centralized usage pattern for a provider to flag, and no abuse team to notify. The Cloud Security Alliance made this point directly in its [ARTEX research note](https://labs.cloudsecurityalliance.org/research/csa-research-note-artex-agentic-pentest-tool-korean-banks-20/): because models can be run locally, defenders shouldn't rely on model-vendor safeguards to stop this activity. In fact, [GTIG has already observed](https://cloud.google.com/blog/topics/threat-intelligence/from-prompting-to-autonomy-the-evolution-of-adversarial-ai/) a China-linked actor deploying local open-weight models inside compromised cloud environments—meaning the inference is happening on your own compute, under your identities, and inside your network egress.

We've seen this trajectory building for a while. In June 2025, [GTIG identified APT28's PROMPTSTEAL](https://cloud.google.com/blog/topics/threat-intelligence/threat-actor-usage-of-ai-tools) querying Qwen2.5-Coder-32B-Instruct through the Hugging Face API to generate commands during live operations against Ukraine. It was the first malware observed querying an LLM in the wild. It didn't need a frontier model; it just needed a model good enough to answer.

# **Why this is so hard to detect**

I want to come back to what I [wrote last month about detection fidelity](https://jvehent.org/2026/09/22/detection-fidelity-ai-agents.html), because the ARTEX campaigns illustrate the problem quite clearly. The user agents Microsoft observed were `python-requests`, `Python-urllib`, and `curl`. The Korean intrusions consisted of well-formed API queries against services built to answer those queries. This is [living off the land](https://jvehent.org/2026/03/13/Is-Living-Off-The-Land-the-New-Zero-Day.html) at the application and control-plane layer, with no malware binary to catch and no high-fidelity tripwire to trip.

Looking at where the signal actually lived in the Korean bank intrusions, the traffic came from dozens of addresses across several countries. No single request looked anomalous on its own. Instead, the intrusion only became visible when looking at the co-occurrence of weak signals:

* a single session or workflow touching an unusual number of distinct business objects,  
* object identifiers incrementing or changing systematically across requests,  
* sensitive fields being returned in bulk,  
* the exact same query shape arriving simultaneously from rotating network sources.

Taken individually, each of those looks like normal application traffic. Together, they're a breach. This goes back to the argument I made a year ago about [probabilities and low signal-to-noise](https://jvehent.org/2025/09/15/probability-signal-noise-detection.html). When you're dealing with an agentic attacker, correlation isn't a nice-to-have optimization on top of your rule engine—it is the detection. There is no single deterministic event waiting to fire an alert, because the attacker is using your own interfaces the exact way they were designed to be used, just faster than a human operator would and from dozens of places at once.

# **The defender roadmap**

The attacker's marginal cost per target is collapsing, while the detection cost per alert hasn't moved and volume is increasing.

* **Non-human identities need advanced UEBA.** Identity compromise already accounted for 83% of breaches in [Google Cloud's H1 2026 Threat Horizons report](https://cloud.google.com/security/report/resources/cloud-threat-horizons-report-h1-2026) and these campaigns confirm that non-human identities are a critical attack vector that defenders must monitor closely. Inventory every service account and application identity, enforce least privilege on multi-tenant consent grants, and build high-priority detections around credential issuance and access control grants.  
* **Invest heavily on least-privilege and access control.** There are still many API endpoints in the wild that will happily return sensitive data simply by providing the correct identifier in the query. Enforce strict server-side checks for identity, role, and object ownership on every sensitive query. No amount of fancy detection engineering will save an environment that doesn’t have a solid and consistent security baseline.  
* **Invest in probabilistic correlation—and test the escalation path behind it.** Build data pipelines that correlate weak signals into strong ones. Just as importantly, replay an attack scenario to verify that when combined signals cross a probability threshold, a human actually gets paged. We saw this exact failure mode in [Hugging Face's July 2026 incident disclosure](https://huggingface.co/blog/security-incident-july-2026): their sensors captured thousands of discrete signals across short-lived sandboxes, credentials, and VPN enrollments, but without correlation and an escalation path that paged a responder, those individual events failed to surface as an active attack. A detection pipeline that fires into a void is a problem I keep coming back to, and it shows up in post-mortems over and over again.

The practical question to ask our engineering and detection teams isn’t whether we’re ready for AI attackers in the abstract, but instead to focus on something narrower and testable: *if an agent ran a thousand well-formed queries against our customer-facing APIs from thirty rotating addresses over four days, what signals would our pipeline correlate, and who would get paged?* 

The answer is likely not one you’ll be comfortable with…  
