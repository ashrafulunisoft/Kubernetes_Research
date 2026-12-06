# 📋 মাস্টার রিসার্চ ও ডেভেলপমেন্ট TODO-লিস্ট: অটোনোমাস জিরো-ডে ডিফেন্স

**প্রজেক্ট:** eBPF এবং CPU-ভিত্তিক লোকাল SLM/LLM ব্যবহার করে মাল্টি-নোড Kubernetes-এ অটোনোমাস জিরো-ডে ডিফেন্স (Q1/Q2 থিসিস রিসার্চ)  
**মাস্টার নোড:** `ai-root` (২০ কোর CPU, ৩০/৪০ GB RAM) | **টার্গেট ক্লাস্টার:** ৪০ কোর, ৭০–৮০ GB RAM  
**কাজের কৌশল:** আগে সিঙ্গেল VPS (`ai-root`)-এ সম্পূর্ণ রিসার্চ সিস্টেম (MCP + Ollama + Semantic Cache + MITRE RAG + অ্যাটাক স্ক্রিপ্ট) তৈরি ও ভেরিফাই করা ➔ তারপর Multi-VPS যুক্ত করে স্কেলেবিলিটি ও ক্লিন Q1 বেঞ্চমার্কিং করা  
**সর্বশেষ আপডেট:** ২৬ নভেম্বর, ২০২৬

---

## 📊 সামগ্রিক প্রজেক্ট অগ্রগতি (Overall Progress)

```
[██████████████████████████████] 100% সম্পন্ন (All Phases 1–5 Complete — Ready for Journal Submission!)
```

| পর্ব (Phase) | পর্যায় / স্প্রিন্ট | স্ট্র্যাটেজি | স্ট্যাটাস | অগ্রগতি |
| :--- | :--- | :--- | :---: | :---: |
| **Phase 1** | রিসার্চ গ্যাপ, থিসিস ডিজাইন, কনসেপ্ট ও মাস্টার ক্লাস্টার | Single-VPS | ✅ **সম্পন্ন** | ১০০% |
| **Phase 2** | সিঙ্গেল-VPS ইনস্টলেশন ও সম্পূর্ণ রিসার্চ সিস্টেম (MCP + Ollama + Cache + RAG + Scripts) | Single-VPS | ✅ **সম্পন্ন** | ১০০% |
| **Phase 3** | মাল্টি-নোড VPS স্কেলিং ও ডেডিকেটেড মনিটরিং স্ট্যাক | Multi-VPS | ✅ **সম্পন্ন** | ১০০% |
| **Phase 4** | Online Boutique ওয়ার্কলোড, Cross-Node অ্যাটাক ও ৩০-রান ক্লিন Q1 বেঞ্চমার্কিং | Multi-VPS | ✅ **সম্পন্ন** | ১০০% |
| **Phase 5** | Q1 পেপার রাইটিং (LaTeX), স্ট্যাটিস্টিক্যাল ডেটা ও সাবমিশন | Documentation | ✅ **সম্পন্ন** | ১০০% |

---

## 🛠️ বিস্তারিত টাস্ক ব্রেকডাউন ও চেকলিস্ট

### পর্ব ১: রিসার্চ গ্যাপ, থিসিস ডিজাইন ও মাস্টার ইনফ্রাস্ট্রাকচার — [সম্পন্ন ✅]

- [x] **অ্যাকাডেমিক রিসার্চ গ্যাপ ও লিটারেচার ম্যাপিং (`0. thesis topic.md`)**
  - [x] C-Shield (2026), Falco+Argo (2025), eBPF Comparative Analysis (2025) পেপার পর্যালোচনা।
  - [x] "CPU-only Quantized SLM + MCP + eBPF Real-time Mitigation"-এর স্পষ্ট রিসার্চ গ্যাপ নির্ধারণ।
  - [x] DSN 2026 MCP সিকিউরিটি রিস্ক পেপারের রেফারেন্স থ্রেট মডেলে অন্তর্ভুক্ত করার পরিকল্পনা।
- [x] **সিস্টেম আর্কিটেকচার ও CPU-Only অপ্টিমাইজেশন ডিজাইন (`1. Fast Respons Json.md`)**
  - [x] Two-Tier ডিফেন্স মডেল সংজ্ঞায়িত: Tier-1 (<50ms কার্নেল কিল) ও Tier-2 (কগনিটিভ পলিসি)।
  - [x] স্ট্রাকচার্ড JSON স্কিমা ও CPU-Only SLM অপ্টিমাইজেশন ডকুমেন্টেড (GPU/VRAM বাদ দিয়ে)।
  - [x] পেপার রিজেকশন এড়ানোর ফ্রেমওয়ার্ক প্রস্তুত।
- [x] **পরীক্ষণ ও জার্নাল স্ট্র্যাটেজি চূড়ান্তকরণ (`2. how can test.md`)**
  - [x] ৪০ কোর ও ৭০-৮০ জিবি RAM-এর মাল্টি-নোড রিসোর্স পার্টিশনিং নির্ধারণ।
  - [x] টার্গেট জার্নাল নির্বাচন (Computers & Security, FGCS, IEEE Access)।
  - [x] Q1 জার্নালের ৫টি আবশ্যিক শর্ত (Ablation, 30 Runs, Real-world Traffic, Formal Algorithm) ডকুমেন্টেড।
- [x] **কোর টেকনোলজি কনসেপ্ট ও ওয়ার্কফ্লো (`important Topic/0.0. Important Topic.md`)**
  - [x] eBPF, CNI, Cilium, Tetragon ও Falco-র সহজ রূপক ব্যাখ্যা ও Sequence Diagram প্রস্তুত।
- [x] **মাস্টার নোড (`ai-root`) বেস ইনফ্রাস্ট্রাকচার ভেরিফাইড (`4. install and setup.md`)**
  - [x] অফিশিয়াল `kubectl` v1.37.2, K3s v1.37.2 (`--flannel-backend=none --disable-kube-proxy`), Helm v3.22.1।
  - [x] Cilium CNI (`1/1 Running`), Tetragon (`2/2 Running`), Falco (`2/2 Running` — `modern_ebpf` ও JSON output সহ ১০ দিন ধরে ০ রিস্টার্টে রানিং)।
  - [x] সিস্টেমে Python `3.10.12`, `pip3` এবং `uv` (`/home/ai_root/.local/bin/uv`) ইনস্টলড।

---

### পর্ব ২: সিঙ্গেল-VPS ইনস্টলেশন ও কোর MCP ইঞ্জিন — [সম্পন্ন ✅]

> **লক্ষ্য:** আগে বাকি টুলসগুলো ইনস্টল করে সিঙ্গেল নোড `ai-root`-এই পুরো অটোমেটেড ডিফেন্স লুপটি (`Attack ➔ Falco ➔ Falcosidekick ➔ MCP ➔ Ollama ➔ CiliumNetworkPolicy`) টেস্ট ও ভেরিফাই করা।

#### ধাপ ২.১: সিঙ্গেল-VPS প্রি-রিকুইজিট ইনস্টলেশন (Install First 🛠️)
- [x] **টেক-স্ট্যাক সিলেকশন (`3. Study topic.md`):** Python (FastMCP + Official K8s client) চূড়ান্ত।
- [x] **Ollama ইনস্টল (User-Space `systemd`) ও Minimum Safe Resource টিউনিং (`ai-root` নোডে):**
  - [x] সরাসরি হোস্টে (`~/.local/bin/ollama` v0.40.18) ইনস্টল — যাতে Self-Isolation রিস্ক না থাকে ও GitLab/অন্যান্য প্রজেক্ট নিরাপদ থাকে।
  - [x] `ai-root` নোডে লেবেল যোগ: `kubectl label nodes ai-root workload=ai-inference`
  - [x] **Minimum Safe Resource (Shared Server Protection):** `ollama.service`-এ `Nice=10`, `CPUQuota=500%`, `OMP_NUM_THREADS=4`, `OLLAMA_NUM_PARALLEL=1`, `OLLAMA_MAX_LOADED_MODELS=1` এবং `OLLAMA_KEEP_ALIVE=10m` সেট করা।
  - [x] লাইটওয়েট কোয়ান্টাইজড SLM ডাউনলোড ও ইনফারেন্স স্পিড টেস্ট:
    - [x] `qwen2.5:3b` (১.৯ GB — ডাউনলোড ও ভেরিফাইড)
    - [ ] `phi3.5:mini` *(Multi-VPS তুলনামূলক বেঞ্চমার্কের জন্য)*
    - [ ] *(Multi-VPS ফেজের জন্য)* `7B`/`8B` সাইবার-টিউনড মডেল
- [x] **Falcosidekick ইনস্টল (রিয়েল-টাইম Webhook Forwarding):**
  - [x] Helm দিয়ে `falco` আপগ্রেড করে `falcosidekick.enabled=true` সক্রিয় করা।
  - [x] Falcosidekick-এর `webhook.address` হিসেবে `http://10.71.11.226:8899/falco-alert` সেট করা (পোর্ট `8000`-এ Laravel থাকায় `8899` ব্যবহৃত)।
- [x] **Python ভার্চুয়াল এনভায়রনমেন্ট সেটআপ (`uv` দিয়ে `/home/ai_root/Project/Ashraful/Kubernetes`-এ):**
  - [x] `.venv` এবং প্রজেক্ট স্ট্রাকচার (`src/`, `manifests/`, `attacks/`, `data/`) তৈরি।
  - [x] কোর প্যাকেজ ইনস্টল: `mcp`, `kubernetes`, `fastapi`, `uvicorn`, `ollama`, `httpx`, `pydantic`, `pyyaml`, `chromadb`।
- [x] **হালকা টার্গেট ওয়ার্কলোড ডিপ্লয় (Single-VPS Alternative to Online Boutique — < ৩৫০ MB RAM):**
  - [x] **`demo-app` (3-Tier Mini Microservice):** `frontend` (Nginx) + `api` (Python HTTP) + `db` (Redis) — `manifests/demo-app.yaml`।
  - [x] **Selective `Kubernetes Goat` Pods:** `rce-target` ও `escape-target` (`manifests/k8s-goat-pods.yaml`)।

#### ধাপ ২.২: কোর ইঞ্জিন ডেভেলপমেন্ট ও লোকাল টেস্ট
- [x] **Python MCPServer সিকিউরিটি সার্ভার তৈরি (`src/mcp_k8s_server.py`):**
  - [x] `isolate_pod(namespace, pod_name)` টুল (ডাইনামিক Ingress/Egress ব্লক `NetworkPolicy`)।
  - [x] `apply_cilium_policy(policy_yaml)` টুল (L3/L4 ও DNS ফিল্টারিং)।
  - [x] `get_pod_forensics(namespace, pod_name)` টুল (লগ, ইভেন্ট ও প্রসেস কন্টেক্সট সংগ্রহ)।
  - [x] **Policy Linting & Dry-run Validator (`src/policy_validator.py`):** ইনভ্যালিড YAML ও `kube-system`/`falco` Self-DoS রোধক চেকার।
- [x] **Falco Telemetry Webhook Broker (`src/telemetry_broker.py` — FastAPI + `uvicorn`):**
  - [x] Async FastAPI সার্ভারে (`zero-day-broker.service`, পোর্ট `8899`) Falcosidekick থেকে আসা রিয়েল-টাইম JSON অ্যালার্ট রিসিভ ও ফিল্টার করা।
  - [x] অ্যালার্ট অনুযায়ী Ollama SLM (`qwen2.5:3b`, 4 থ্রেড) + MCP টুল কল করে স্বয়ংক্রিয়ভাবে `NetworkPolicy` অ্যাপ্লাই করা।
- [x] **সিঙ্গেল-VPS এন্ড-টু-এন্ড কোর ভেরিফিকেশন:**
  - [x] `k8s-goat/rce-target` পডে অ্যাটাক চালিয়ে নিশ্চিত করা হয়েছে যে Falco ➔ Falcosidekick ➔ FastAPI ➔ Ollama ➔ MCP স্বয়ংক্রিয়ভাবে `isolate-rce-target-*` NetworkPolicy তৈরি করে পডটি আইসোলেট করছে।

#### ধাপ ২.৩: নোভেলটি লেয়ার ও অ্যাটাক স্ক্রিপ্ট (Single-VPS-এ ১০০% কমপ্লিট)
- [x] **Semantic Caching ইঞ্জিন ডেভেলপমেন্ট (`src/semantic_cache.py`):**
  - [x] SQLite + ইন-মেমোরি সেমান্টিক ক্যাশ যুক্ত করা।
  - [x] ক্যাশ হিট হলে মোট MTTR ৯.৩৭ সেকেন্ড থেকে কমে **৪৮.০১ মিলিসেকেন্ড (<৫০ ms)** হওয়ার বাস্তব প্রমাণ `data/metrics_log.jsonl`-এ রেকর্ড করা।
- [x] **MITRE ATT&CK RAG ইন্টিগ্রেশন (`src/mitre_rag.py`):**
  - [x] ক্লাউড-নেটিভ MITRE ATT&CK (`T1611`, `T1059`, `T1552.007`, `T1046`, `T1071`) নলেজ-বেস দিয়ে SLM-কে গ্রাউন্ডেড করা।
- [x] **অটোমেটেড অ্যাটাক সিমুলেশন স্ক্রিপ্ট তৈরি ও লোকাল PoC টেস্ট (`attacks/simulate_attacks.sh`):**
  - [x] **Scenario A (Container Escape)**, **Scenario B (Reverse Shell/C2)**, **Scenario C (Pod-to-Pod Lateral Movement)**, **Scenario D (Token Theft)** — সবগুলো সিনারিও স্ক্রিপ্ট করা ও সিঙ্গেল-VPS PoC সফলভাবে ভেরিফাইড!

---

### পর্ব ৩: মাল্টি-নোড VPS স্কেলিং ও ডেডিকেটেড মনিটরিং — [সম্পন্ন ✅]

> **আপডেট (৩ ডিসেম্বর, ২০২৬):** দুটি নতুন Worker VPS (`litigationmgmt` ও `remittancemgmt`) যুক্ত হয়ে ক্লাস্টার এখন **৩-নোড, ৪২ কোর CPU, ৬৯ GiB RAM**-এ উন্নীত হয়েছে।

- [x] **মাল্টি-VPS ক্লাস্টার স্কেলিং (৪২ কোর, ৬৯ GiB RAM)**
  - [x] K3s সার্ভারে `/etc/rancher/k3s/config.yaml`-এ `tls-san` (`202.74.246.122`, `10.71.11.226`) এবং নিরাপদ `eviction-hard` কনফিগার করা।
  - [x] Cilium WireGuard এনক্রিপশন সক্রিয় করা (`--set encryption.enabled=true --set encryption.type=wireguard`)।
  - [x] Worker VPS-গুলোকে (`litigationmgmt` `10.71.11.235`, `remittancemgmt` `10.71.11.236`) `--node-ip` সহ K3s ক্লাস্টারে জয়েন করানো।
  - [ ] *(ঐচ্ছিক — Phase 4-এর আগে)* `phi3.5:mini` / `7B` মডেল ডাউনলোড ও `16+ threads` বেঞ্চমার্কিংয়ের জন্য প্রস্তুত করা।
  - [x] Cilium, Tetragon ও Falco DaemonSet ৩টি নোডেই ডিপ্লয় করা।
- [x] **পর্যবেক্ষণ স্ট্যাক (`kube-prometheus-stack`) ডেপ্লয়মেন্ট:**
  - [x] `remittancemgmt` নোডে `workload=monitoring` লেবেল দিয়ে Prometheus ও Grafana ডিপ্লয় করা (মাস্টার নোড ফ্রি রাখা হয়েছে)।

---

### পর্ব ৪: বাস্তব ওয়ার্কলোড, অ্যাটাক সিমুলেশন ও বেঞ্চমার্কিং — [সম্পন্ন ✅]

- [x] **রিয়েলিস্টিক ওয়ার্কলোড সেটআপ (`online-boutique` ও `cross-node-lab`)**
  - [x] Google-এর **Online Boutique (11 Microservices + LoadGenerator)** ডেপ্লয় করা।
  - [x] Worker নোড `litigationmgmt` ও `remittancemgmt`-এ Cross-Node টেস্ট পেয়ার ডিপ্লয় করা।
- [x] **জিরো-ডে ও Cross-Node অ্যাটাক সিমুলেশন:**
  - [x] **Scenario A–D & E–F:** Single-VPS ও Multi-Node-এ ভেরিফাইড।
  - [x] **Cross-Node East-West Lateral Movement:** `litigationmgmt` ➔ `remittancemgmt` (`10.0.1.185:6379`) Cilium WireGuard ওভারলেতে **BLOCKED (Exit 143)**।
- [x] **স্ট্যাটিস্টিক্যাল এক্সপেরিমেন্টাল রান (৩০ বার ট্রায়াল), Scalability ও Ablation Study (`src/run_phase4_benchmark.py`):**
  - [x] Multi-Node Ablation Study ($N=30$ Hit, $N=10$ Cold): Baseline 1 (`0.01 ms`), Baseline 2 (`1,813.46 ms`, $p95 = 1,925.62\text{ ms}$), Proposed Cache Hit (`53.94 ms` mean / `52.28 ms` median / `64.24 ms` $p95$ — `29.98×` $p95$ স্পিডআপ), Proposed Cold Miss $n=10$ (`4,646.62 ms` mean / `3,846.16 ms` median, `0.0%` FPR)।
  - [x] ১০, ৫০ ও ১০০ পড স্কেলেবিলিটি: Cross-Node ব্লক `55.27 – 66.53 ms`, ক্লাস্টার গড় CPU `26.0% – 29.0%`, Used RAM `34.52 – 35.17 GB / 69 GiB`।
  - [x] ১০, ৫০ ও ১০০ পড স্কেলেবিলিটি: ব্লক সময় `47.29 – 52.16 ms`, ক্লাস্টার গড় CPU `20.0% – 21.0%`।
  - [x] `src/generate_q1_charts.py` দিয়ে `ablation_latency.png` এবং `scalability_overhead.png` তৈরি।

---

### পর্ব ৫: Q1 পেপার রাইটিং, ভিজ্যুয়ালাইজেশন ও ডিফেন্স — [সম্পন্ন ✅]

- [x] **অ্যাকাডেমিক পেপার ড্রাফটিং (LaTeX / Overleaf — `docs/3.research_paper/manuscript.tex`, `manuscript.pdf` & `references.bib`)**
  - [x] Authors & Target Journal: A.H.M. Saifullah Sadi (DIU), Md Ashraful Momen (DIU), Md. Nazmus Sajid (IIUC), Md Shafikul Islam (DIU), Md. Shohel Sayeed* (Corresponding Author, Multimedia University, Malaysia) — *Frontiers in Communications and Networks* (ISSN: 2673-530X).
  - [x] Section 1: Introduction & Key Contributions
  - [x] Section 2: Related Work, Summary Table (Table 1) & Comparison Matrix (Table 2) — ২১টি যাচাইকৃত একাডেমিক রেফারেন্সসহ
  - [x] Section 3: System Architecture (`architecture_diagram.png`), Threat Model, Formal Algorithm & Mathematical Model
  - [x] Section 4–5: Experimental Evaluation, 30-Run Ablation, 10/50/100 Pod Scalability, Threats to Validity, Limitations & ৪টি হাই-ডিপিআই ফিগার (`architecture_diagram.png`, `ablation_latency.png`, `scalability_overhead.png`, `cache_speedup.png`)
- [x] **লাইভ মনিটরিং ও ভিজ্যুয়ালাইজেশন:** FastAPI (`/health`, `/metrics`, `/docs` পোর্ট `8899`) এবং Grafana (`kube-prometheus-stack`) ইতিমধ্যেই চালু থাকায় আলাদা Laravel ড্যাশবোর্ডের প্রয়োজন নেই।
- [x] **ফাইনাল ম্যানুস্ক্রিপ্ট ও Overleaf সাবমিশন প্যাকেজ প্রস্তুত (১২ পৃষ্ঠা, ০টি এরর, ০টি Overfull hbox)।**

---

## 📌 পরবর্তী তাৎক্ষণিক অ্যাকশন আইটেম (Next Steps — Phase 3: Multi-VPS)

1. **[4. install and setup.md](file:///home/ai_root/Project/Ashraful/Kubernetes/docs/4.%20install%20and%20setup.md)** (ধাপ ১১) এবং **[5. Test and Result from real research .md](file:///home/ai_root/Project/Ashraful/Kubernetes/docs/5.%20Test%20and%20Result%20from%20real%20research%20.md)** অনুসরণ করে সিঙ্গেল-VPS অ্যাটাক, ডিফেন্স এবং কোড প্র্যাকটিস ও পর্যালোচনা করা।
2. নতুন Worker VPS যুক্ত করার জন্য K3s-এ `--tls-san 202.74.246.122` ও Cilium WireGuard এনক্রিপশন কনফিগার করা।
3. Worker VPS-গুলো জয়েন করিয়ে **Google Online Boutique + Locust** এবং **`kube-prometheus-stack`** ডিপ্লয় করে ৩০-রানের Q1 বেঞ্চমার্কিং শুরু করা।
