# 📘 সম্পূর্ণ রিসার্চ পেপার, সিস্টেম ওয়ার্কফ্লো, ডায়াগ্রাম ও অ্যালগরিদম — ধাপে ধাপে বাংলা গাইড

**পেপারের শিরোনাম:** *Autonomous Zero-Day Threat Containment and Cognitive Mitigation in Multi-Node Kubernetes Using eBPF, Model Context Protocol, and CPU-Only Small Language Models*  
**লেখকবৃন্দ:** Md. Ashraful Momen¹ (DIU), Md. Najzus Sajid² (IIUC), Prof. Dr. A. H. M. Saifullah Sadi¹* (DIU), Prof. Shafikul Islam¹ (DIU)  
**টার্গেট জার্নাল:** *Frontiers in Communications and Networks* (ISSN: `2673-530X`, Q2)

---

## ১. গবেষণার মূল সমস্যা ও আমাদের সমাধান (সহজ ভাষায়)

Kubernetes ক্লাস্টারে যখন একটি কন্টেইনারের ভেতরে হ্যাকার ঢুকে পড়ে (যেমন: `/etc/shadow` বা সার্ভিস অ্যাকাউন্ট টোকেন পড়া, রিভার্স শেল খোলা, কন্টেইনার এস্কেপ করা বা অন্য নোডের ডাটাবেসে অ্যাটাক করা), তখন Kubernetes-এর সাধারণ অডিট লগ এগুলো ধরতে পারে না। কারণ এগুলো **Linux Kernel-এর সিস্টেম কল (Syscall)** স্তরে ঘটে।

বর্তমান সমাধানগুলোর ৩টি বড় সমস্যা আছে (যাকে আমরা পেপারে **Latency–Cognition–Cost Trilemma** বলেছি):
1. **Static Rule (যেমন Falco + Argo):** দ্রুত কাজ করে, কিন্তু নতুন (Zero-Day) অ্যাটাকের ধরন বা পডের লাইভ কনটেক্সট বুঝতে পারে না; ভুল রুলে সুস্থ সার্ভিসও বন্ধ করে দিতে পারে।
2. **Cloud / GPU LLM (যেমন C-Shield):** বুদ্ধিমান, কিন্তু এর জন্য দামি GPU সার্ভার লাগে অথবা ক্লাউডে ডেটা পাঠাতে হয়—যা ব্যাংক, ডিফেন্স বা Air-gapped সার্ভারে প্রাইভেসি ও খরচের কারণে সম্ভব নয়।
3. **Agentic নিরাপত্তা ঝুঁকি (MCP Prompt Injection & Self-DoS):** AI-কে সরাসরি Kubernetes-এর কন্ট্রোল দিলে হ্যাকার পড-লগের ভেতর লুকানো প্রম্পট ইনজেকশন দিয়ে AI-কে দিয়েই `kube-system` বা `coredns` বন্ধ করিয়ে দিতে পারে!

### আমাদের পেপারের ৪টি মূল অবদান (Novelty):
1. **GPU ছাড়াই CPU-Only SLM:** মাত্র **৪টি CPU থ্রেডে** (`qwen2.5:3b` বা `llama3.2:3b`, `Nice=10`, `CPUQuota=500%`) GitLab ও ২৫+ প্রোডাকশন কন্টেইনারের সাথেই Zero-Downtime স্বয়ংক্রিয় ডিফেন্স।
2. **Two-Tier Hybrid Architecture:** কার্নেল লেভেলে `<50 ms`-এ **Tetragon `SIGKILL`** (Tier-1) এবং পাশাপাশি অ্যাসিঙ্ক্রোনাসভাবে **Falco + MCP + SLM** দিয়ে পড-লেভেল নেটওয়ার্ক আইসোলেশন (Tier-2)।
3. **Anti-Poisoning $O(1)$ Semantic Cache:** পরিচিত ও পুনরাবৃত্ত অ্যাটাকে **`53.94 ms`** গড় (`52.28 ms` মিডিয়ান, `64.24 ms` $p95$)—যা ক্যাশ-বিহীন মডেলের চেয়ে **`29.98×`** ($p95$) এবং সিঙ্গেল-নোডে **`259.23×`** দ্রুত।
4. **MCP-Native Guardrails (`policy_validator.py`):** `kube-system`, `falco`, `kube-public`, `kube-node-lease` এবং খালি `podSelector` হার্ড-ব্লক করে Self-DoS ও Cache Poisoning ঠেকানো।

---

## ২. প্রথম থেকে শেষ পর্যন্ত কোন টুল কীভাবে কাজ করে (Step-by-Step Workflow)

ক্লাস্টারে কোনো অ্যাটাক হওয়ার পর **১ম মিলিসেকেন্ড থেকে আইসোলেশন পর্যন্ত** কোন টুলের পর কোন টুল কাজ করে, তার ধারাবাহিক ধাপ নিচে দেওয়া হলো:

### ধাপ ০: সিস্টেম আর্কিটেকচারের অবস্থান
- **Data Plane (Kubernetes 3-Node K3s Cluster):** `ai-root` (Master, 20 Cores, 39 GiB), `litigationmgmt` (Worker 1, 10 Cores, 15 GiB), `remittancemgmt` (Worker 2, 12 Cores, 15 GiB) — মোট **৪২ কোর, ৬৯ GiB RAM**। নোডগুলোর ভেতর **Cilium v1.20.4 (WireGuard এনক্রিপশনসহ)** নেটওয়ার্কিং চলছে।
- **Out-of-Band Control Plane (`ai-root` হোস্ট OS):** Kubernetes পডের ভেতরে না রেখে সরাসরি হোস্ট লিনাক্সে `zero-day-broker.service` (FastAPI, পোর্ট `8899`, IP `10.71.11.226`) এবং `ollama.service` (CPU-Only) চালানো হয়—যাতে হ্যাকার কোনো পড দখল করলেও ডিফেন্স ব্রোকারকে ধরতে না পারে।

---

### ধাপ ১: Tier-1 — Cilium Tetragon eBPF (কার্নেল লেভেল তাৎক্ষণিক কিল, `<50 ms`)
- **কখন কাজ করে:** পডের ভেতর যেকোনো প্রোগ্রাম চালু হওয়ার (`sys_execve` syscall) সাথে সাথেই, ইউজার-স্পেস বা AI-এর কোনো অপেক্ষা না করে।
- **কীভাবে কাজ করে:** Tetragon-এ `TracingPolicyNamespaced` (`tier1-block-escape-and-dropper`) লোড করা আছে। হ্যাকার যদি কন্টেইনার এস্কেপ করার জন্য `/nsenter` বা ড্রপ করা ম্যালওয়্যার `/evil_miner` রান করার চেষ্টা করে, Tetragon লিনাক্স কার্নেলের ভেতর থেকেই **`SIGKILL` (Exit Code 137)** পাঠিয়ে `<50 ms`-এ প্রসেসটি মেরে ফেলে।
- **কেন এটি জরুরি:** CPU-তে AI চিন্তা করতে ৪–১২ সেকেন্ড সময় নিতে পারে; এই সময়ের মধ্যে যেন ম্যালওয়্যার কোনো ক্ষতি করতে না পারে, তাই Tier-1 ঢাল হিসেবে কাজ করে।

---

### ধাপ ২: Falco (`modern_ebpf`) + Falcosidekick (রিয়েল-টাইম অ্যালার্ট প্রেরণ)
- **কখন কাজ করে:** পডের ভেতর সন্দেহজনক আচরণ (যেমন: `/etc/shadow` পড়া, ServiceAccount টোকেন পড়া, নতুন বাইনারি চালানো, বা ক্রস-নোড পোর্ট স্ক্যান) ঘটলে।
- **কীভাবে কাজ করে:** Falco কার্নেলের `modern_ebpf` দিয়ে syscall ধরে একটি JSON অ্যালার্ট তৈরি করে (`rule`, `namespace`, `pod_name`, `proc_name`, `output`)। এরপর **Falcosidekick** ওয়েবхуকের মাধ্যমে সেই JSON-টি **`HTTP POST http://10.71.11.226:8899/falco-alert`** ঠিকানায় পাঠায় (সাথে `X-Broker-Auth` সিক্রেট হেডার)।

---

### ধাপ ৩: FastAPI Telemetry Broker (`src/telemetry_broker.py`) — গেটকিপার ফিল্টারিং
ব্রোকার অ্যালার্টটি পাওয়ার সাথে সাথেই ৩টি নিরাপত্তা চেক করে:
1. **Fail-Closed Authentication (`X-Broker-Auth`):** হেডারে সঠিক `BROKER_SHARED_SECRET` না থাকলে সাথে সাথে **`HTTP 401 Unauthorized`** ফেরত দেয়। (সিক্রেট সেট না থাকলে সার্ভারই চালু হয় না।)
2. **Docker Noise Filtering:** একই হোস্টে চলা সাধারণ Docker কন্টেইনার (যেমন `gitlab`, `ctm_postgres`) থেকে আসা অ্যালার্টে `k8s.ns.name` বা `k8s.pod.name` থাকে না—ব্রোকার এগুলো ইগনোর করে (`missing_k8s_pod_metadata`)।
3. **Self-DoS Protected Namespace Guard:** অ্যালার্টের নেমস্পেস যদি `kube-system`, `falco`, `kube-public`, বা `kube-node-lease` হয়, তবে ব্রোকার শুরুতেই রিজেক্ট করে (`protected_namespace`)—যাতে হ্যাকার প্রম্পট ইনজেকশন দিয়ে কোর DNS (`coredns`) বন্ধ করতে না পারে।

---

### ধাপ ৪: MCP Forensics (`src/mcp_k8s_server.py` → `get_pod_forensics`)
- **গুরুত্বপূর্ণ ক্রম:** আগে ফরেনসিকস সংগ্রহ হয়, তারপর Semantic Cache চেক হয়! (কারণ ক্যাশের চাবি বা Signature বানাতে পডের আসল `app` লেবেল জানা দরকার।)
- **কী কাজ করে:** Kubernetes API থেকে আক্রান্ত পডের লেবেল (`labels`), IP, নোডের নাম, কন্টেইনার ইমেজ এবং **সর্বশেষ ১৫ লাইন লগ (`recent_logs`)** তুলে আনে।

---

### ধাপ ৫: $O(1)$ Semantic Cache (`src/semantic_cache.py`)
- **Signature তৈরি:** `(rule | namespace | app_label | proc_name)` দিয়ে একটি `SHA-256` হ্যাশ সিগনেচার বানায়।
- **দুইটি পথ:**
  - **Path A — Cache Hit (পুনরাবৃত্ত অ্যাটাক):** যদি RAM/SQLite ক্যাশে সিগনেচারটি পাওয়া যায়, তবে **AI/RAG-কে সম্পূর্ণ বাইপাস (`0.00 ms` LLM সময়)** করে সরাসরি ধাপ ৮-এ চলে যায়! এতে মোট সময় লাগে মাত্র **`~52–54 ms`**।
  - **Path B — Cache Miss (নতুন / অজানা অ্যাটাক):** ক্যাশে না থাকলে ধাপ ৬ ও ধাপ ৭ চলে।

---

### ধাপ ৬: MITRE ATT&CK RAG (`src/mitre_rag.py`)
- Cache Miss হলে, Falco অ্যালার্টের কীওয়ার্ড মিলিয়ে আমাদের কিউরেটেড MITRE ATT&CK নলেজ-বেস (`T1611` Escape to Host, `T1059` Shell/RCE, `T1552.007` Token/Shadow Theft, `T1046` Network Discovery, `T1071` C2 Beaconing) থেকে প্রাসঙ্গিক ট্যাকটিক ও গাইডেন্স বের করে SLM প্রম্পটে যুক্ত করে—যাতে ছোট মডেল হ্যালুসিনেশন না করে।

---

### ধাপ ৭: CPU-Only Ollama SLM (`qwen2.5:3b` বা `llama3.2:3b`)
- **কীভাবে চলে:** `Nice=10`, `CPUQuota=500%`, `OMP_NUM_THREADS=4`, `OLLAMA_NUM_PARALLEL=1`, `num_ctx=2048`, `num_predict=120`, এবং `format="json"` মোডে চলে।
- **আউটপুট:** মডেলটি বিশ্লেষণ করে ৪টি কী-সহ স্ট্রিক্ট JSON দেয়: `{"action": "isolate_pod" | "monitor", "mitre_id": "...", "confidence": 0.95, "reason": "..."}`।
- **নিরাপত্তা ও Anti-Poisoning:**
  - `_safe_confidence()` দিয়ে স্ট্রিং বা ভুল ফরম্যাটের confidence-এ সার্ভার ক্র্যাশ হওয়া আটকানো হয়।
  - **Anti-Poisoning Rule:** শুধুমাত্র `action == "isolate_pod"` এবং `confidence >= 0.85` হলেই সিদ্ধান্তটি Semantic Cache-এ সেভ হয়। কোনো `monitor` সিদ্ধান্ত কখনো ক্যাশে রাখা হয় না—যাতে আক্রমণকারী স্বাভাবিক আচরণের ভান করে ক্যাশ পয়জন করতে না পারে।

---

### ধাপ ৮: MCP Quarantine + Validator + Cilium eBPF Enforcement
যখন সিদ্ধান্ত `isolate_pod` এবং `_safe_confidence >= 0.70` হয় (Cache Hit অথবা Miss থেকে):
1. **পড-লেভেল কোয়ারেন্টাইন লেবেল (`mcp_k8s_server.py`):** শুধু `app` লেবেল সিলেক্ট করলে একই সার্ভিসের সব সুস্থ রেপ্লিকা পডও বন্ধ হয়ে যেত। তাই সিস্টেমটি আগে আক্রান্ত নির্দিষ্ট পডটিতে **`zero-day-defense/quarantined-pod: <pod_name>`** ইউনিক লেবেল লাগায়।
2. **Self-DoS Guard (`policy_validator.py`):** `NetworkPolicy` তৈরি করে Pydantic/YAML ভ্যালিডেটরের মধ্য দিয়ে পাঠানো হয়—এখানে আবার নিশ্চিত করা হয় যে পলিসিটি খালি `podSelector` বা প্রোটেক্টেড নেমস্পেসে যাচ্ছে না।
3. **Cilium eBPF Enforcement:** ভ্যালিডেশন পাস করলে Kubernetes API-তে Default-Deny Ingress/Egress `NetworkPolicy` তৈরি হয়, এবং **Cilium eBPF CNI** WireGuard ওভারলেতে তাৎক্ষণিকভাবে আক্রান্ত পডের সব ইনকামিং ও আউটগোয়িং ট্রাফিক ব্লক করে দেয় (`Exit Code 143`)—অথচ একই নেমস্পেসের সুস্থ পড (`api -> db:6379`) স্বাভাবিকভাবে চলতে থাকে (**Zero Collateral Damage**)।

---

## ৩. আর্কিটেকচার ডায়াগ্রাম (`architecture_diagram.png`) ব্যাখ্যা

পেপারের **Figure 1** দুটি স্পষ্ট জোনে ভাগ করা:
1. **উপরের নীল জোন (Linux Kernel & K3s Data Plane):** এখানে `Target Workloads` (`Online Boutique`, `demo-app`, `k8s-goat`, `cross-node-lab`) থাকে। এখান থেকে Syscall দুই দিকে যায়:
   - ওপরে **Tier-1: Tetragon eBPF**-এ (বিপজ্জনক বাইনারি হলে সাথে সাথে লাল তীরে **`SIGKILL <50ms`** ফেরত যায়)।
   - নিচে **Falco (`modern_ebpf`)**-এ, যা Falcosidekick-এর মাধ্যমে নীল তীরে (`HTTP POST /falco-alert`) নিচের জোনে অ্যালার্ট পাঠায়।
   - ডানপাশে **Cilium eBPF CNI** WireGuard মেশে `O(1)` `NetworkPolicy` কার্যকর করে।
2. **নিচের কমলা জোন (Host Control Plane — Out-of-Band on `ai-root`):**
   - **১. FastAPI Broker (:8899)** → **২. MCP Forensics (`get_pod_forensics`)** → **৩. Semantic Cache**।
   - **Hit (`<55ms`):** বেগুনি তীরে সরাসরি **৬. MCP Isolate & Guard**-এ চলে যায়।
   - **Cache Miss:** নিচে **৪. MITRE ATT&CK RAG** → **৫. CPU Ollama SLM** → কমলা তীরে (`JSON >=0.85 Cached`) **৬. MCP Isolate & Guard**-এ যায়।
   - সবশেষে সবুজ তীরে (`Apply Cilium NetworkPolicy`) ওপরের **Cilium eBPF CNI**-এ নীতি প্রয়োগ করে।

---

## ৪. Algorithm 1 (লাইন-বাই-লাইন বাংলা ব্যাখ্যা) ও গাণিতিক মডেল

### Algorithm 1: Two-Tier Context-Aware Autonomous Mitigation
- **লাইন ১–৩ (Tier-1 Fast Path):** যদি syscall `sys_execve` হয় এবং বাইনারি `/nsenter` বা `/evil_miner` হয়, তবে কার্নেল থেকেই `<50 ms`-এ `KernelSigkill(E.pid)` রিটার্ন করে।
- **লাইন ৪–৬ (Self-DoS Guard):** নেমস্পেস খালি হলে বা `PROTECTED_NAMESPACES`-এ পড়লে `IGNORED` রিটার্ন করে।
- **লাইন ৭–৮ (Forensics & Signature):** `MCP.get_pod_forensics(ns, pod)` থেকে `F.app` বের করে `SHA256(rule || ns || F.app || proc)` দিয়ে সিগনেচার `sig` তৈরি করে।
- **লাইন ৯–১০ (O(1) Cache Hit):** `sig` ক্যাশে থাকলে সরাসরি `SemanticCache.get(sig)` থেকে সিদ্ধান্ত $D$ নেয়।
- **লাইন ১১–১৭ (Cache Miss Path):** ক্যাশে না থাকলে `RetrieveMITRE` থেকে $k=2$ টি টেকনিক আনে, `QueryOllamaSLM` (`threads=4, JSON`) চালায়, এবং `isolate_pod` + `confidence >= 0.85` হলে ক্যাশে রাখে (**Anti-Poisoning**)।
- **লাইন ১৮–২৪ (Enforcement & Validation):** `D.action == isolate_pod` এবং `D.confidence >= 0.70` হলে `BuildNetworkPolicy(ns, F.app)` বানায়, `ValidatePolicy(P)` দিয়ে যাচাই করে `ApplyNetworkPolicy(P)` চালায় এবং `ISOLATED` রিটার্ন করে; নাহলে `MONITORED`।

### গাণিতিক মডেল (Equation 1 — বাস্তব সংখ্যা দিয়ে সহজ ব্যাখ্যা):

#### ১) একটি অ্যাটাক থামাতে মোট সময় ($T_{\text{MTTR}}$):
$$T_{\text{MTTR}} = T_{\text{forensics}} + (1 - h)\cdot(T_{\text{RAG}} + T_{\text{SLM}}) + T_{\text{validate}} + T_{\text{enforce}}$$

- **$T_{\text{forensics}}$ (`~15–25 ms`):** `get_pod_forensics()` দিয়ে পডের লেবেল ও লগ আনতে সময়।
- **$h \in \{0, 1\}$ (Cache Hit সুইচ):**
  - **$h = 0$ (Cache Miss):** প্রথমবার অ্যাটাক এলে $(1-0) = 1$, তাই $T_{\text{RAG}} + T_{\text{SLM}}$ (`~4,600 ms`) যোগ হয় → মোট **`~4,646.62 ms`**।
  - **$h = 1$ (Cache Hit):** পরিচিত অ্যাটাক হলে $(1-1) = 0$, তাই $0 \times (T_{\text{RAG}} + T_{\text{SLM}}) = 0$ → LLM-এর সময় শূন্য হয়ে যায়!
- **$T_{\text{validate}}$ (`<5 ms`) + $T_{\text{enforce}}$ (`~20–33 ms`):** `policy_validator.py` চেক এবং Cilium `NetworkPolicy` বসানোর সময়। ফলে Cache Hit-এ মোট সময় মাত্র **`53.94 ms`**।

#### ২) পুরো ক্লাস্টারের গড় কার্যকর সময় ($\overline{T}_{\text{eff}}(p)$):
$$\overline{T}_{\text{eff}}(p) = p\cdot\overline{T}_{\text{hit}} + (1 - p)\cdot\overline{T}_{\text{cold}}$$

- **$p \in [0, 1]$:** মোট অ্যাটাকের কত অংশ Cache Hit (যেমন $90\%$ হলে $p = 0.90$, আর Cache Miss অংশ $1 - p = 0.10$)।
- **উদাহরণ ($\overline{T}_{\text{hit}} = 53.94\text{ ms}$, $\overline{T}_{\text{cold}} = 4,646.62\text{ ms}$):**
  - $p = 0.90$ (৯০% Hit) হলে: $(0.90 \times 53.94) + (0.10 \times 4,646.62) = 48.55 + 464.66 = \mathbf{513.21\text{ ms}}$।
  - $p = 1.0$ (১০০% Hit) হলে: সরাসরি **`53.94 ms`** (Figure 4-এর সবুজ ড্যাশ লাইন)।

---

## ৫. পরীক্ষার বাস্তব ফলাফল (প্রেজেন্টেশনে বলার জন্য মূল সংখ্যা)

1. **Single-Node 6-Scenario PoC ($N=11$, Table 3 & 4):**
   - Cold Cache ($n=4$): গড় **`13,008.74 ms`**
   - Semantic Cache Hit ($n=7$): গড় **`50.18 ms`** (**`259.23×` স্পিডআপ**, ৯৯.৬১% হ্রাস)
   - Tier-1 Tetragon (`/tmp/evil_miner`): **`<50 ms`** (`SIGKILL`, Exit 137)
   - Scenario F Prompt Injection (`kube-system/coredns`): **`<5 ms`**-এ ব্লক (**Zero Self-DoS**)
   - সুস্থ `api -> db:6379` ট্রাফিক: `API_TO_DB_OK` (**Zero Collateral Damage**)
2. **Multi-Node Ablation Study (Table 5 & Figure 2):**
   - **B1 (Static Rule Overhead, $n=30$):** Mean `0.01 ms`, $p95 = 0.03\text{ ms}$ (কোনো AI/Isolation নেই)
   - **B2 (`Falco + qwen2.5:3b` কেবল ইনফারেন্স, $n=30$):** Mean `1,813.46 ms`, Median `1,629.35 ms`, $p95 = 1,925.62\text{ ms}$
   - **Proposed Cache Hit ($n=30$):** Mean **`53.94 ms`**, Median **`52.28 ms`**, $p95 = 64.24\text{ ms}$ (**`29.98×` $p95$ স্পিডআপ** পুনরাবৃত্ত অ্যাটাকে), `0.0%` FPR
   - **Proposed Fresh Cold Miss ($n=10$):** Mean **`4,646.62 ms`**, Median **`3,846.16 ms`** (রেঞ্জ `3.54–11.99 s`)
3. **Multi-Node Scalability (10, 50, 100 Pods — Table 6 & Figure 3):**
   - Cross-Node WireGuard ব্লক সময়: **`60.12 ms` (১০ পড) → `66.53 ms` (৫০ পড) → `55.27 ms` (১০০ পড)** — অর্থাৎ পড সংখ্যা ১০ গুণ বাড়লেও আইসোলেশন সময় স্থির ($O(1)$) থাকে! ক্লাস্টার CPU: `26.0%–29.0%`, ব্যবহৃত RAM: `34.52–35.17 GB / 69 GiB`।
4. **Cross-Family 3B SLM তুলনা ($N=20$ Runs/Model — Table 7):**
   - Meta **`llama3.2:3b`:** Mean `3,656.97 ms`, $p95 = 4,348.42\text{ ms}$, `100%` Recall, **`0.0%` FPR**
   - Alibaba **`qwen2.5:3b`:** Mean `3,827.89 ms`, $p95 = 4,916.85\text{ ms}$, `100%` Recall, **`0.0%` FPR**
   - *(নোট: প্রাথমিক টেস্টে `1.5B` মডেলে `20.0%` FPR পাওয়া গিয়েছিল, তাই `3B` হলো ন্যূনতম নিরাপদ সীমা।)*

---

## ৬. ডিফেন্স বা রিভিউয়ে সম্ভাব্য কঠিন প্রশ্ন ও আপনার উত্তর (Q&A)

1. **প্রশ্ন: নতুন Zero-Day অ্যাটাকে তো Cache Miss হবে, তখন তো ৪.৬–১২ সেকেন্ড লাগে—এত দেরিতে ক্ষতি হবে না?**
   - **উত্তর:** এই কারণেই আমরা **Two-Tier** ডিজাইন করেছি। ম্যালিশিয়াস বাইনারি বা এস্কেপ (`sys_execve`) ঘটলে **Tier-1 (Tetragon)** AI-এর অপেক্ষা না করেই `<50 ms`-এ কার্নেলে `SIGKILL` করে। Tier-2 অ্যাসিঙ্ক্রোনাসভাবে রুট-কজ বিশ্লেষণ করে পডটিকে নেটওয়ার্ক থেকে বিচ্ছিন্ন করে।
2. **প্রশ্ন: কেন `qwen2.5:3b` নিলেন, ছোট `1.5B` বা শুধু `Qwen`-এর ওপর নির্ভরশীল কি না?**
   - **উত্তর:** আমরা Meta-এর `llama3.2:3b` এবং Alibaba-এর `qwen2.5:3b` উভয়ই ৪-থ্রেড CPU-তে টেস্ট করেছি—উভয়ই `100%` Recall ও `0.0%` FPR দিয়েছে (অর্থাৎ ফ্রেমওয়ার্কটি মডেল-অ্যাগনস্টিক)। ছোট `1.5B` মডেলে `20%` False Positive হওয়ায় আমরা 3B ব্যবহার করেছি।
3. **প্রশ্ন: `monitor` সিদ্ধান্ত কেন Semantic Cache-এ রাখা হয় না?**
   - **উত্তর:** **Anti-Cache-Poisoning** নিরাপত্তার জন্য। নাহলে হ্যাকার কোনো স্বাভাবিক কাজের ভান করে ক্যাশে `monitor` এন্ট্রি ঢুকিয়ে পরবর্তীতে আসল অ্যাটাক বাইপাস করতে পারত। তবে এর একটি ট্রেড-অফ হলো আনক্যাশড benign অ্যালার্ট `OLLAMA_NUM_PARALLEL=1`-এ সিরিয়ালাইজ হয় (`~0.25 alerts/s`), যা আমরা Limitations সেকশনে সৎভাবে উল্লেখ করেছি।
4. **প্রশ্ন: হ্যাকার যদি পডের ভেতরের লগ বা অ্যালার্টে Prompt Injection দিয়ে `kube-system` বন্ধ করতে চায়?**
   - **উত্তর:** দুটি স্তরে এটি আটকানো আছে: (১) ব্রোকার শুরুতেই `PROTECTED_NAMESPACES` ব্লক করে, এবং (২) `policy_validator.py` যেকোনো `NetworkPolicy` অ্যাপ্লাইয়ের আগে স্কিমা, নেমস্পেস এবং খালি `podSelector` চেক করে রিজেক্ট করে।
