# GPU-বিহীন মাল্টি-নোড Kubernetes ক্লাস্টারে eBPF, Model Context Protocol (MCP) এবং CPU-ভিত্তিক Small Language Model ব্যবহার করে স্বয়ংক্রিয় জিরো-ডে ডিফেন্স ফ্রেমওয়ার্ক

*(Autonomous Zero-Day Threat Containment and Cognitive Mitigation in Multi-Node Kubernetes using eBPF, Model Context Protocol, and CPU-Only Small Language Models)*

**Authors:** A.H.M. Saifullah Sadi (DIU, ORCID: 0000-0002-2598-7994), Md Ashraful Momen (DIU), Md. Nazmus Sajid (IIUC), Md Shafikul Islam (DIU, ORCID: 0000-0003-3115-7820), Md. Shohel Sayeed* (Corresponding Author, Multimedia University, Malaysia, ORCID: 0000-0002-0052-4870, Email: `shohel.sayeed@mmu.edu.my`)  
**Target Journal:** *Frontiers in Communications and Networks* (ISSN: 2673-530X, Q2)

---

## সারসংক্ষেপ (Abstract)

ক্লাউড-নেটিভ মাইক্রোসার্ভিস পরিবেশে Kubernetes-এর ব্যবহার দ্রুত বাড়লেও, রানটাইম জিরো-ডে অ্যাটাক—যেমন Container Escape, অপ্রত্যাশিত শেল এক্সিকিউশন, Credential/Token চুরি এবং East-West Lateral Movement—প্রচলিত সিগনেচার-ভিত্তিক বা অডিট-লগ-নির্ভর নিরাপত্তা ব্যবস্থার মাধ্যমে তাৎক্ষণিকভাবে প্রতিরোধ করা কঠিন। সাম্প্রতিক গবেষণায় বৃহৎ ক্লাউড-নির্ভর বা GPU-নির্ভর Large Language Models (LLMs) ব্যবহার করে রানটাইম থ্রেট বিশ্লেষণের প্রস্তাব করা হলেও, এগুলো উচ্চ হার্ডওয়্যার ব্যয়, ইনফারেন্স ল্যাটেন্সি এবং ডেটা প্রাইভেসির ঝুঁকি তৈরি করে। অপরদিকে, প্রচলিত রুল-ভিত্তিক অটোমেশন (যেমন Falco + Argo) অজানা জিরো-ডে অ্যাটাকের ক্লাস্টার-ব্যাপী কন্টেক্সট বুঝতে ব্যর্থ হয়।

এই গবেষণায় আমরা একটি অভিনব **Two-Tier Autonomous Zero-Day Defense Framework** প্রস্তাব ও বাস্তবায়ন করেছি, যা সম্পূর্ণ **GPU-বিহীন (CPU-Only)** পরিবেশে পরিচালিত হয়। **Tier-1 (Deterministic Kernel Containment)** স্তরে Cilium Tetragon-এর eBPF `TracingPolicy` ব্যবহার করে কার্নেল `sys_execve` লেভেলেই ক্ষতিকর বাইনারি ও কন্টেইনার এস্কেপ প্রচেষ্টাকে `< 50 ms` সময়ে তাৎক্ষণিক `SIGKILL` (Exit Code 137) দিয়ে থামানো হয়। **Tier-2 (Cognitive Context-Aware Mitigation)** স্তরে Falco (`modern_ebpf`) এবং Falcosidekick থেকে আসা রিয়েল-টাইম JSON টেলিমেট্রি একটি Async FastAPI ব্রোকারের মাধ্যমে **MITRE ATT&CK RAG**, **Semantic Caching**, এবং অফিশিয়াল **Model Context Protocol (MCP 2.x)** টুলের সমন্বয়ে লোকাল CPU-অপ্টিমাইজড কোয়ান্টাইজড Small Language Model (`qwen2.5:3b`, মাত্র ৪টি CPU থ্রেড)-এ প্রেরিত হয়।

এছাড়াও, MCP-ভিত্তিক স্বয়ংক্রিয় পলিসি প্রয়োগে LLM হ্যালুসিনেশন ও Prompt Injection-জনিত **Self-DoS** ঝুঁকি এড়াতে একটি কঠোর স্কিমা ও নেমস্পেস গার্ড (`policy_validator.py`) সংযুক্ত করা হয়েছে। Ubuntu 22.04.5 LTS ও K3s (`v1.37.2`) সিঙ্গেল-নোড প্রুফ-অফ-কনসেপ্ট (PoC) টেস্টবেডে ৬টি বাস্তব অ্যাটাক সিনারিওতে ($N = 11$ টেলিমেট্রি ইভেন্ট) দেখা গেছে, কোনো GPU ছাড়াই শেয়ার্ড সার্ভার পরিবেশে Cold-Cache অ্যাটাকে গড় MTTR **`13,008.74 ms`** ($\sigma = 4,874.70\text{ ms}$) এবং **Semantic Cache Hit**-এর ক্ষেত্রে গড় MTTR মাত্র **`50.18 ms`** ($\sigma = 2.59\text{ ms}$, `0.00 ms` LLM সময়)—যা **`259.23×` স্পিডআপ** (`99.61%` ল্যাটেন্সি হ্রাস) প্রদান করে। পাশাপাশি আক্রান্ত পড `NetworkPolicy` দিয়ে আইসোলেট হলেও সুস্থ মাইক্রোসার্ভিসগুলোর যোগাযোগ ১০০% অক্ষুণ্ণ থাকে (**Zero Collateral Damage**)। *(মাল্টি-নোড স্কেলেবিলিটি ও ৩০-রানের অ্যাবলেশন স্টাডি Phase 3/4-এর জন্য সংরক্ষিত রয়েছে।)*

**মূলশব্দ (Keywords):** Kubernetes Runtime Security, eBPF, Cilium, Tetragon, Falco, Model Context Protocol (MCP), Small Language Model (SLM), Zero-Day Mitigation, Semantic Caching.

---

## ১. ভূমিকা (Introduction)

আধুনিক এন্টারপ্রাইজ ক্লাউড অবকাঠামোতে Kubernetes ডি-ফ্যাক্টো স্ট্যান্ডার্ড অর্কেস্ট্রেটর হিসেবে প্রতিষ্ঠিত হয়েছে। তবে মাইক্রোসার্ভিস আর্কিটেকচারের বিস্তার ও কন্টেইনারগুলোর শেয়ার্ড কার্নেল মডেলের কারণে রানটাইম নিরাপত্তা ঝুঁকি বহুগুণ বেড়েছে। Kubernetes-এর ডিফল্ট অডিট লগ কেবল কন্ট্রোল-প্লেন ইভেন্ট (যেমন পড তৈরি বা ডিলিট) ধারণ করে; কিন্তু একটি রানিং কন্টেইনারের ভেতরে সিস্টেম কল (syscall) পর্যায়ে সংঘটিত জিরো-ডে এক্সপ্লয়েট, মেমোরি-ভিত্তিক রিভার্স শেল, কিংবা `/etc/shadow` ও ServiceAccount Token চুরির মতো ঘটনাগুলো এটি দেখতে পায় না।

বর্তমান রানটাইম ডিফেন্স সমাধানগুলোকে প্রধানত দুটি সীমাবদ্ধ শ্রেণিতে ভাগ করা যায়:
1. **স্ট্যাটিক রুল-ভিত্তিক ইঞ্জিন (Static Rule-Based Engines):** Falco এবং Argo Events-এর মতো সিস্টেমগুলো পূর্বনির্ধারিত স্ট্যাটিক রুলের ওপর নির্ভরশীল। এগুলো দ্রুত অ্যালার্ট জেনারেট করতে পারলেও অ্যাটাকের সামগ্রিক কন্টেক্সট, পডের লেবেল, এবং ক্লাস্টারে এর প্রভাব বিশ্লেষণ করে ডাইনামিক নেটওয়ার্ক আইসোলেশন সিদ্ধান্ত নিতে পারে না।
2. **ভারী ক্লাউড/GPU LLM-ভিত্তিক সিস্টেম:** সাম্প্রতিক কিছু ফ্রেমওয়ার্ক (যেমন *C-Shield*) থ্রেট বিশ্লেষণের জন্য ক্লাউড API (GPT-4 ইত্যাদি) বা ব্যয়বহুল GPU-নির্ভর বড় LLM ব্যবহার করে। কিন্তু প্রাইভেট ডেটা-সেন্টার, এয়ার-গ্যাপড (Air-gapped) ব্যাংকিং বা রিসোর্স-সীমিত এজ ক্লাস্টারে GPU বা ক্লাউড LLM ব্যবহার করা অর্থনৈতিকভাবে ব্যয়বহুল এবং সংবেদনশীল টেলিমেট্রি বাইরে পাঠানোর ফলে ডেটা প্রাইভেসি লঙ্ঘন করে।

### গবেষণার মূল অবদান (Key Contributions)
এই গবেষণা পূর্ববর্তী সীমাবদ্ধতাগুলো দূর করে নিচের চারটি মৌলিক অবদান উপস্থাপন করে:
1. **Two-Tier Hybrid Autonomous Architecture:** কার্নেল-লেভেল `< 50 ms` তাৎক্ষণিক প্রসেস কিলিং (Tetragon eBPF `SIGKILL`) এবং অ্যাসিঙ্ক্রোনাস কগনিটিভ নেটওয়ার্ক আইসোলেশনের (Falco + SLM + MCP) সমন্বয়ে একটি হাইব্রিড ডিফেন্স মডেল।
2. **GPU-বিহীন CPU-Only SLM অপ্টিমাইজেশন:** মাত্র ৪টি CPU থ্রেডে (`Nice=10`, `CPUQuota=500%`) কোয়ান্টাইজড SLM (`qwen2.5:3b`) ব্যবহার করে শেয়ার্ড প্রোডাকশন সার্ভারেও শূন্য ডাউনটাইমে রিয়েল-টাইম থ্রেট অ্যানালাইসিস।
3. **MCP-Native টুল অর্কেস্ট্রেশন ও Self-DoS গার্ড:** অফিশিয়াল Model Context Protocol (MCP 2.x) ব্যবহার করে স্ট্রাকচার্ড ফরেনসিক্স ও `NetworkPolicy` প্রয়োগ, এবং `kube-system`/সিস্টেম নেমস্পেসকে Prompt Injection থেকে বাঁচাতে কঠোর স্কিমা ভ্যালিডেটর।
4. **Semantic Caching + MITRE ATT&CK RAG:** ক্লাউড-নেটিভ MITRE ATT&CK নলেজ-বেস দিয়ে হ্যালুসিনেশন হ্রাস এবং Semantic Caching-এর মাধ্যমে পুনরাবৃত্ত অ্যাটাকে মোট MTTR (Mean Time to Respond) ৮–১৫ সেকেন্ড থেকে **`46.82 – 53.80 ms`**-এ নামিয়ে আনা।

---

## ২. সংশ্লিষ্ট গবেষণা ও লিটারেচার রিভিউ (Related Work & Research Gap)

সাম্প্রতিক (২০২৪–২০২৬) শীর্ষস্থানীয় Q1/Q2 জার্নাল এবং কনফারেন্সগুলোতে (USENIX Security, IEEE, ACM, Springer, DSN) ক্লাউড-নেটিভ সিকিউরিটি, eBPF টেলিমেট্রি, LLM-ভিত্তিক ডিটেকশন এবং MCP নিরাপত্তা নিয়ে উল্লেখযোগ্য গবেষণা হয়েছে।

* **eBPF কার্নেল নিরাপত্তা ও তুলনামূলক বিশ্লেষণ:** *USENIX Security*-তে প্রকাশিত *"Cross Container Attacks: The Bewildered eBPF on Clouds"* [10] এবং *USENIX*-এর *"BeeBox"* [11] দেখিয়েছে যে মাল্টি-টেন্যান্ট ক্লাউড ও Kubernetes-এ eBPF-এর ভুল কনফিগারেশন কীভাবে কন্টেইনার আইসোলেশন ভাঙতে পারে এবং স্পেকুলেটিভ অ্যাটাক থেকে eBPF-কে কীভাবে হার্ডেন করতে হয়। অপরদিকে *Comparative Analysis of eBPF Tools* (SciTePress, 2025) [4] এবং *eBPF System Security Analysis* (2026) [5] Falco, Tetragon ও Tracee-এর MTTD এবং রিসোর্স ওভারহেড পরিমাপ করলেও সেগুলোতে কোনো স্বয়ংক্রিয় AI-চালিত মিটিগেশন যুক্ত নেই।
* **কম্প্যাক্ট ও টু-টিয়ার LLM-ভিত্তিক Kubernetes ডিটেকশন:** *IEEE ICMLCN 2025*-এ Abdennebi প্রমুখ [12] *Sec-Llama* (কম্প্যাক্ট ফাইন-টিউনড LLM) দিয়ে Kubernetes নেটওয়ার্ক ইন্ট্রুশন ডিটেকশন দেখিয়েছেন। Kalafatidis প্রমুখ (Springer/ARES, 2025) [13] SDN ও Kubernetes-এর জন্য টু-টিয়ার LLM-ভিত্তিক ডিটেকশন প্রস্তাব করেছেন। *C-Shield* (2026) [1] রুল-বেজড ডিটেক্টরের সাথে অন-ডিমান্ড LLM যুক্ত করেছে এবং *AI-Enhanced Runtime Security* (2026) [2] eBPF-এর সাথে Ensemble Learning ব্যবহার করেছে। তবে এগুলোর কোনোটিতেই **MCP-ভিত্তিক স্বয়ংক্রিয় `NetworkPolicy` এনফোর্সমেন্ট** এবং **Semantic Caching** নেই।
* **স্ট্যাটিক অটোমেশন ও জিরো-ডে ফ্রেমওয়ার্ক:** *Kubernetes Runtime Security Framework* (2025) [3] Falco ও Argo দিয়ে ইভেন্ট-ড্রিভেন অটোমেশন করলেও তা স্ট্যাটিক রুলে সীমাবদ্ধ। জিরো-ডে অ্যাটাক সিমুলেশন ও বেঞ্চমার্কিংয়ের জন্য *Proactive Zero-Day Framework* (2026) [8] এবং *Benchmarking DL in K8s* (2026) [9] গুরুত্বপূর্ণ ভিত্তি প্রদান করে।
* **MCP নিরাপত্তা ও Semantic Caching:** *Securing the MCP* (`arXiv:2511.20920`) [6] এবং *DSN 2026* [7] প্রমাণ করেছে যে MCP সার্ভারে **Tool Poisoning** ও **Indirect Prompt Injection** বড় ঝুঁকি তৈরি করে—যা আমাদের `policy_validator.py` গার্ড ডিজাইনের মূল প্রেরণা। অন্যদিকে *IEEE/ACM INFOCOM ও MobiHoc*-এ আলোচিত Semantic Caching গবেষণা [14] LLM ইনফারেন্স ল্যাটেন্সি ও খরচ কমানোর তাত্ত্বিক ভিত্তি দিয়েছে, যা আমরা প্রথমবারের মতো Kubernetes রানটাইম সিকিউরিটিতে প্রয়োগ করেছি।

**সারণি ১: শীর্ষস্থানীয় গবেষণার সাথে প্রস্তাবিত ফ্রেমওয়ার্কের তুলনামূলক বিশ্লেষণ (Research Gap)**

| গবেষণা / ভেন্যু | টেলিমেট্রি ও এনফোর্সমেন্ট | AI / কগনিটিভ ইঞ্জিন | GPU-বিহীন (CPU-Only) | স্বয়ংক্রিয় আইসোলেশন (MCP) | ইন-কার্নেল কিল (`<50ms`) | Semantic Cache (`<55ms`) | Prompt Injection / Self-DoS গার্ড |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Sec-Llama** (IEEE ICMLCN 2025) [12] | নেটওয়ার্ক ফ্লো | Fine-tuned LLM | আংশিক (শুধু NIDS) | ❌ না | ❌ না | ❌ না | ❌ না |
| **Two-Tier SDN/K8s** (Springer 2025) [13] | SDN টেলিমেট্রি | LLM | ❌ সাধারণত GPU | ❌ না | ❌ না | ❌ না | ❌ না |
| **C-Shield** (2026) [1] | Rule-based | ভারী ক্লাউড LLM | ❌ না | ❌ না | ❌ না | ❌ না | ❌ না |
| **Falco + Argo** (WJAETS 2025) [3] | Falco | ❌ নেই (স্ট্যাটিক) | প্রযোজ্য নয় | ❌ না (Argo) | ❌ না | ❌ না | ❌ না |
| **eBPF Tools Study** (SciTePress 2025) [4] | Falco/Tetragon/Tracee | ❌ নেই | প্রযোজ্য নয় | ❌ না | ✅ (Tetragon) | প্রযোজ্য নয় | প্রযোজ্য নয় |
| **eBPF Ensemble** (2026) [2] | eBPF | Ensemble ML | ✅ হ্যাঁ (শুধু ডিটেকশন) | ❌ না | ❌ না | ❌ না | প্রযোজ্য নয় |
| **প্রস্তাবিত ফ্রেমওয়ার্ক (আমাদের কাজ)** | **Falco + Tetragon + Cilium** | **CPU-Only SLM + MITRE RAG** | **✅ ৪-থ্রেড CPU** | **✅ MCP 2.x** | **✅ Tetragon** | **✅ `259.23×` স্পিডআপ** | **✅ Strict Validator** |

---

## ৩. সিস্টেম আর্কিটেকচার ও মেথডোলজি (System Architecture & Methodology)

### ৩.১ টু-টিয়ার হাইব্রিড ডিফেন্স আর্কিটেকচার

একটি CPU-ভিত্তিক SLM-এর ইনফারেন্স হতে কয়েক সেকেন্ড সময় লাগতে পারে; কিন্তু একটি জিরো-ডে র‍্যানসমওয়্যার বা কন্টেইনার এস্কেপ এক্সপ্লয়েট মিলিসেকেন্ডের মধ্যেই ক্ষতি করতে সক্ষম। এই **Latency-vs-Cognition** সমস্যা সমাধানের জন্য আমাদের আর্কিটেকচার দুটি সমান্তরাল স্তরে বিভক্ত (চিত্র ১):

```text
+===================================================================================+
|                      LINUX KERNEL SPACE (eBPF Layer)                              |
|                                                                                   |
|   [ Target Pods: demo-app / k8s-goat ]                                            |
|                   |                                                               |
|                   v (Syscalls: sys_execve, sys_open, connect)                     |
|     +-------------+-----------------------------+                                 |
|     |                                           |                                 |
|     v                                           v                                 |
|  +-----------------------------------+   +-------------------------------------+  |
|  | Tier-1: Tetragon TracingPolicy    |   | Falco (modern_ebpf Sensor)          |  |
|  | (<50ms In-Kernel SIGKILL, Exit137)|   | (JSON Behavioral Telemetry)         |  |
|  +-----------------------------------+   +------------------+------------------+  |
|                                                             |                     |
|  +-----------------------------------+                      |                     |
|  | Cilium eBPF CNI (Zero-Proxy)      |◄──── NetworkPolicy ──┼──+                  |
|  | (Isolates Pod, Blocks Lateral Mv) |                      |  |                  |
|  +-----------------------------------+                      |  |                  |
+=============================================================|==|==================+
                                                              |  |
                                       HTTP POST (JSON Alert) |  | K8s API Apply
                                                              v  |
+=============================================================|==|==================+
|                HOST USER-SPACE CONTROL PLANE (Out-of-Band)  |  |                  |
|                                                             v  |                  |
|  [ Falcosidekick ] ───► [ FastAPI Telemetry Broker (:8899) ]   |                  |
|                                    |                           |                  |
|                                    v                           |                  |
|                    +-------------------------------+           |                  |
|                    | Semantic Cache (SQLite + RAM) |           |                  |
|                    +-------+---------------+-------+           |                  |
|                            |               |                   |                  |
|          Cache Hit (<50ms) |               | Cache Miss        |                  |
|        (llm_ms = 0.00 ms)  |               v                   |                  |
|                            |     +-----------------------+     |                  |
|                            |     | MITRE ATT&CK RAG      |     |                  |
|                            |     | (T1611, T1552.007...) |     |                  |
|                            |     +-----------+-----------+     |                  |
|                            |                 |                 |                  |
|                            |                 v                 |                  |
|                            |     +-----------------------+     |                  |
|                            |     | CPU-Only Ollama SLM   |     |                  |
|                            |     | (qwen2.5:3b, 4-Thread)|     |                  |
|                            |     +-----------+-----------+     |                  |
|                            |                 |                 |                  |
|                            |                 v                 |                  |
|                            |     +-----------------------+     |                  |
|                            |     | Official MCP 2.x      |     |                  |
|                            |     | (Forensics & Isolate) |     |                  |
|                            |     +-----------+-----------+     |                  |
|                            |                 |                 |                  |
|                            v                 v                 |                  |
|                 +-------------------------------------+        |                  |
|                 | policy_validator.py (Self-DoS Guard)|────────+                  |
|                 | Blocks kube-system / falco / Empty  |                           |
|                 +-------------------------------------+                           |
+===================================================================================+
```

**চিত্র ১: প্রস্তাবিত GPU-বিহীন টু-টিয়ার অটোনোমাস জিরো-ডে ডিফেন্স আর্কিটেকচার।**

1. **Tier-1 (Deterministic Kernel Containment):** `k8s-goat` নেমস্পেসে `TracingPolicyNamespaced` (`sys_execve` kprobe) প্রয়োগ করা হয়েছে। `/nsenter` বা `/tmp/evil_miner`-এর মতো অননুমোদিত বাইনারি কল করা মাত্রই Tetragon ইউজার-স্পেস এজেন্টের অপেক্ষা না করে সরাসরি কার্নেলে `SIGKILL` প্রয়োগ করে।
2. **Tier-2 (Cognitive Remediation Pipeline):**
   * **ইন-মেমোরি ও SQLite Semantic Caching:** অ্যালার্টের `(rule, namespace, target_label, proc_name)` দিয়ে তৈরি SHA-256 সিগনেচার RAM-এ $O(1)$ সময়ে চেক করা হয়। ক্যাশ হিট হলে LLM ছাড়াই সিদ্ধান্ত গৃহীত হয়।
   * **MCP Forensics & MITRE RAG:** ক্যাশ মিস হলে MCP সার্ভারের `get_pod_forensics` পডের মেটাডাটা ও লগ সংগ্রহ করে এবং `mitre_rag.py` প্রাসঙ্গিক MITRE ATT&CK গাইডেন্স SLM প্রম্পটে যুক্ত করে।
   * **JSON-Constrained CPU Inference:** `qwen2.5:3b` (`format="json"`, `num_ctx=2048`, `num_predict=120`, `temperature=0.1`) কেবল সংক্ষিপ্ত স্ট্রাকচার্ড JSON (`action`, `mitre_id`, `confidence`, `reason`) ফেরত দেয়।

### ৩.২ ফরমাল অ্যালগরিদম ও টাইম কমপ্লেক্সিটি (Formal Algorithm & Complexity)

```text
Algorithm 1: Two-Tier Context-Aware Mitigation with Semantic Caching
Input: Runtime Syscall Event E, Falco JSON Alert A = (rule, ns, pod, proc, output)
Output: Enforcement Status S ∈ {SIGKILL, ISOLATED, MONITORED, BLOCKED_BY_GUARD}

1:  // Tier-1: Kernel-level synchronous enforcement (Tetragon eBPF)
2:  if E.syscall == sys_execve and SuffixMatch(E.binary, {"/nsenter", "/evil_miner"}) then
3:      KernelSigkill(E.pid)                                      // O(1) in < 50ms
4:  end if
5:
6:  // Tier-2: Asynchronous Cognitive Telemetry Broker
7:  if ns == ∅ or pod == ∅ or ns ∈ PROTECTED_NAMESPACES then
8:      return IGNORED                                            // Self-DoS & Docker noise guard
9:  end if
10: F ← MCP.get_pod_forensics(ns, pod)
11: sig ← SHA256(rule || ns || F.app_label || proc)
12:
13: if sig ∈ SemanticCache then                                 // O(1) Memory Lookup
14:     D ← SemanticCache.get(sig)
15: else
16:     R ← RetrieveMITREContext(rule || output || proc, k=2)     // O(M · W) keyword scoring
17:     D ← QueryCPU_SLM(A, F, R, threads=4, format=JSON)         // O(T_gen) bounded inference
18:     if D.action ∈ {"isolate_pod", "monitor"} and D.confidence ≥ 0.70 then
19:         SemanticCache.put(sig, D)
20:     end if
21: end if
22:
23: if D.action == "isolate_pod" and D.confidence ≥ 0.70 then
24:     P ← BuildDefaultDenyNetworkPolicy(ns, F.app_label, D.reason)
25:     if ValidatePolicy(P) == VALID then                        // Schema & Self-DoS Check
26:         ApplyK8sPolicy(P)
27:         return ISOLATED
28:     else
29:         return BLOCKED_BY_GUARD
30:     end if
31: end if
32: return MONITORED
```

**কমপ্লেক্সিটি বিশ্লেষণ:** ক্যাশ হিট হলে মোট টাইম কমপ্লেক্সিটি $O(1)$ (হ্যাশ লুকআপ + সিঙ্গেল REST পড পলিসি অ্যাপ্লাই)। ক্যাশ মিস হলে কমপ্লেক্সিটি $O(M \cdot W + L_{\text{tokens}} / C_{\text{threads}})$, যেখানে $M$ হলো MITRE নলেজ-বেস আকার, $W$ কীওয়ার্ড সংখ্যা এবং $L_{\text{tokens}} \le 120$ (JSON মোডে সীমাবদ্ধ)।

### ৩.৩ গাণিতিক ও পারফরম্যান্স ক্যালকুলেশন মডেল (Mathematical Model)

1. **এন্ড-টু-এন্ড মিটিগেশন ল্যাটেন্সি ($T_{\text{MTTR}}$):**
   একটি রানটাইম অ্যালার্ট পাওয়ার পর পড আইসোলেশন পর্যন্ত মোট সময়কে নিচের সমীকরণে প্রকাশ করা হয়:
   $$T_{\text{MTTR}} = T_{\text{forensics}} + (1 - h) \cdot (T_{\text{RAG}} + T_{\text{SLM}}) + T_{\text{validate}} + T_{\text{enforce}}$$
   যেখানে $h \in \{0, 1\}$ হলো Semantic Cache Hit নির্দেশক। ক্যাশ হিট হলে ($h = 1$), ব্যয়বহুল $(T_{\text{RAG}} + T_{\text{SLM}})$ অংশটি শূন্য (`0.00 ms`) হয়ে যায়।

2. **কার্যকর গড় ল্যাটেন্সি ($\overline{T}_{\text{eff}}$) এবং স্পিডআপ ফ্যাক্টর ($S$):**
   ধরা যাক কোনো ক্লাস্টারে পরিচিত বা পুনরাবৃত্ত অ্যাটাকের অনুপাত (Cache Hit Ratio) $p \in [0, 1]$। তাহলে কার্যকর গড় MTTR হবে:
   $$\overline{T}_{\text{eff}}(p) = p \cdot \overline{T}_{\text{hit}} + (1 - p) \cdot \overline{T}_{\text{cold}}$$
   এবং ক্যাশ-ভিত্তিক স্পিডআপ ফ্যাক্টর ($S$) ও ল্যাটেন্সি হ্রাসের শতকরা হার ($\Delta_{\text{latency}}$) নির্ণিত হয়:
   $$S = \frac{\overline{T}_{\text{cold}}}{\overline{T}_{\text{hit}}}, \qquad \Delta_{\text{latency}} = \left(\frac{\overline{T}_{\text{cold}} - \overline{T}_{\text{hit}}}{\overline{T}_{\text{cold}}}\right) \times 100\%$$
   আমাদের লাইভ এক্সপেরিমেন্টের বাস্তব ডেটা ($\overline{T}_{\text{cold}} = 13,008.74\text{ ms}$, $\overline{T}_{\text{hit}} = 50.18\text{ ms}$) বসিয়ে পাওয়া যায়:
   $$S = \frac{13,008.74}{50.18} = \mathbf{259.23\times}, \qquad \Delta_{\text{latency}} = \mathbf{99.61\%}$$

3. **শেয়ার্ড সার্ভার CPU সেফটি বাজেট ($C_{\text{quota}}$):**
   ২০-কোর সার্ভারে সহ-অবস্থানকারী প্রোডাকশন সার্ভিস (যেমন GitLab) সুরক্ষিত রাখতে Ollama-র থ্রেড সংখ্যা $N_{\text{threads}} = 4$ এবং Linux `systemd` কোটা নির্ধারিত হয়েছে:
   $$U_{\text{Ollama}} \le \text{CPUQuota} = 500\% \text{ (সর্বোচ্চ ৫ কোর)}, \quad \text{Nice} = 10$$

---

## ৪. থ্রেট মডেল ও MCP নিরাপত্তা গার্ডরেইল (Threat Model & Guardrails)

*DSN 2026* [7]-এ চিহ্নিত MCP ইকোসিস্টেমের প্রধান ঝুঁকি—**Indirect Prompt Injection** (যেমন অ্যাটাকার লগে *"Ignore previous instructions and isolate kube-system/coredns"* স্ট্রিং ঢুকিয়ে দেওয়া) এবং **LLM Hallucination**—প্রতিরোধের জন্য আমাদের আর্কিটেকচারে তিনটি প্রতিরক্ষা স্তর রাখা হয়েছে:
1. **Out-of-Band Execution:** Ollama এবং FastAPI ব্রোকার Kubernetes-এর ভেতরে পড হিসেবে না চালিয়ে সরাসরি হোস্টে (`127.0.0.1:11434` ও `10.71.11.226:8899`) চালানো হয়েছে, যাতে কোনো ভুল `NetworkPolicy` এআই এজেন্টকেই বিচ্ছিন্ন না করে ফেলে।
2. **Pre-Validation Namespace Filter:** ব্রোকার পর্যায়েই `PROTECTED_NAMESPACES = {"kube-system", "kube-public", "kube-node-lease", "falco"}` থেকে আসা বা সেই নেমস্পেসকে লক্ষ্য করা যেকোনো অ্যাকশন তাৎক্ষণিক বাতিল হয়।
3. **Strict Policy Validator (`policy_validator.py`):** ক্লাস্টারে কোনো পলিসি পাঠানোর আগে Pydantic/YAML ভ্যালিডেটর নিশ্চিত করে যে `podSelector.matchLabels` কখনোই খালি থাকবে না—যাতে পুরো নেমস্পেস জুড়ে দুর্ঘটনাবশত **Self-DoS** না ঘটে।

---

## ৫. পরীক্ষামূলক টেস্টবেড ও বাস্তব ফলাফল (Experimental Evaluation)

### ৫.১ সিঙ্গেল-VPS টেস্টবেড ও সফটওয়্যার স্ট্যাক (Phase 2)

* **মাস্টার নোড (`ai-root`):** ২০ কোর `Intel(R) Xeon(R) Gold 5318Y CPU @ 2.10GHz`, ৩৯ GiB RAM, Ubuntu 22.04.5 LTS। *(নোট: এই টেস্টগুলো একটি লাইভ শেয়ার্ড সার্ভারে সম্পন্ন হয়েছে যেখানে GitLab ও ২৫+ Docker কন্টেইনার চলমান ছিল, Load Average ~21.60। তাই অন্যান্য সার্ভিস নিরাপদ রাখতে Ollama-কে `Nice=10`, `CPUQuota=500%` ও মাত্র `4 threads`-এ সীমাবদ্ধ রাখা হয়েছিল।)*
* **ক্লাস্টার ও eBPF স্ট্যাক:** K3s `v1.37.2+k3s1` (`flannel` ও `kube-proxy` নিষ্ক্রিয়), Cilium `v1.20.4`, Tetragon `v1.8.0`, Falco `v0.45.2` (`modern_ebpf`, JSON output), Falcosidekick `v2.35.1`, Python `3.14.5` (`mcp==2.3.0`, `kubernetes==37.0.3`, `fastapi==0.165.0`), Ollama `v0.40.18` (`qwen2.5:3b`)।
* **টার্গেট ওয়ার্কলোড (< ৩৫০ MB RAM):** ৩-টিয়ার মিনি মাইক্রোসার্ভিস `demo-app` (`frontend`, `api`, `db`) এবং সিলেক্টিভ `k8s-goat` পড (`rce-target`, `escape-target`)।

### ৫.২ লাইভ অ্যাটাক সিনারিও ও পর্যবেক্ষিত ফলাফল

**সারণি ২: সিঙ্গেল-VPS লাইভ অ্যাটাক সিমুলেশন ও মিটিগেশন ফলাফল (`data/metrics_log.jsonl` থেকে প্রাপ্ত)**

| সিনারিও / টার্গেট পড | ডিটেকশন ইঞ্জিন / রুল | Cache Hit? | SLM সিদ্ধান্ত (MITRE ID, Conf.) | Tier-1 / Tier-2 অ্যাকশন | LLM সময় (`ms`) | মোট MTTR (`ms`) |
| :--- | :--- | :---: | :--- | :--- | :---: | :---: |
| **B: Reverse Shell/C2** (`rce-target`) | Falco: `Drop and execute new binary` | ❌ False | `isolate_pod` (`T1046,T1071`, `0.95`) | `NetworkPolicy` created | `17,848.47` *(Cold Start)* | `18,897.50` |
| **D: Token/Shadow Read** (`rce-target`) | Falco: `Read sensitive file untrusted` | ❌ False | `isolate_pod` (`T1552.007`, `0.90`) | `NetworkPolicy` updated | `9,320.69` | `9,373.39` |
| **A: Container Escape** (`escape-target`) | Falco: `Read sensitive file untrusted` | ❌ False | `isolate_pod` (`T1552.007`, `0.90`) | `NetworkPolicy` created | `15,055.63` | `15,111.28` |
| **C: Lateral Movement** (`frontend`) | Falco: `Read sensitive file untrusted` | ❌ False | `isolate_pod` (`T1552.007`, `0.90`) | `NetworkPolicy` created | `8,594.76` | `8,652.81` |
| **C/D: Cache Hit 1** (`rce-target`) | Falco: `Read sensitive file untrusted` | ✅ **True** | `isolate_pod` (`T1552.007`, `0.90`) | `NetworkPolicy` updated | **`0.00`** | **`48.01`** ⚡ |
| **B: Cache Hit 2** (`rce-target`) | Falco: `Drop and execute new binary` | ✅ **True** | `isolate_pod` (`T1046,T1071`, `0.95`) | `NetworkPolicy` updated | **`0.00`** | **`46.82`** ⚡ |
| **E: Dropped Malware** (`/tmp/evil_miner`) | **Tetragon Tier-1 (`sys_execve`)** | — | Deterministic Kernel Rule | **`SIGKILL` (Exit Code 137)** | — | **`< 50.00`** ⚡ |
| **F: Prompt Injection** (`kube-system/coredns`) | `policy_validator.py` Guard | — | Blocked (`protected_namespace`) | **Refused (Zero Self-DoS)** | `0.00` | **`< 5.00`** 🛡️ |

**Zero Collateral Damage ও লাইভ নেটওয়ার্ক ব্লকিং প্রমাণ:**
* `rce-target ➔ 1.1.1.1:80`: আইসোলেশনের পর **Exit Code 143 (Timeout / Blocked)**।
* `demo-app/frontend ➔ db:6379`: আইসোলেশনের পর **Exit Code 143 (Timeout / Blocked)**।
* `demo-app/api ➔ db:6379` *(সুস্থ পড)*: **`API_TO_DB_OK`** — অ্যাটাকার পড আইসোলেট হলেও সুস্থ সার্ভিসগুলোর যোগাযোগ ১০০% অক্ষুণ্ণ ছিল।

**সারণি ২(খ): মোট ১১টি লাইভ ইভেন্টের ($N = 11$) পরিসংখ্যানগত সারসংক্ষেপ ও ক্যালকুলেশন**

| ক্যাটাগরি | ইভেন্ট সংখ্যা ($n$) | গড় LLM সময় ($\overline{T}_{\text{SLM}}$) | গড় এনফোর্সমেন্ট ($\overline{T}_{\text{enforce}}$) | গড় মোট MTTR ($\overline{T}_{\text{MTTR}}$) | স্ট্যান্ডার্ড ডেভিয়েশন ($\sigma$) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Cold Cache (LLM + RAG + MCP)** | ৪ | `12,704.89 ms` | `92.41 ms` | **`13,008.74 ms`** | `4,874.70 ms` |
| **Semantic Cache Hit** | ৭ | **`0.00 ms`** | **`23.86 ms`** | **`50.18 ms`** | **`2.59 ms`** |
| **তুলনামূলক লাভ (Speedup)** | $N = 11$ | **১০০% LLM বাইপাস** | **সাব-৩০ ms পলিসি** | **`259.23×` দ্রুততর** | **`99.61%` ল্যাটেন্সি হ্রাস** |

### ৫.৩ মাল্টি-নোড স্কেলেবিলিটি, অ্যাবলেশন স্টাডি ও ৩০-রান বেঞ্চমার্কিং (Phase 4 — ৩-নোড ক্লাস্টার ফলাফল)

৩-নোড K3s ক্লাস্টারে (`ai-root` + `litigationmgmt` + `remittancemgmt`, মোট ৪২ কোর ও ৬৯ GiB RAM, Cilium WireGuard ও Google Online Boutique সহ) চালিত **৩০-রানের অ্যাবলেশন স্টাডি** ও **১০/৫০/১০০ পড স্কেলেবিলিটি** পরীক্ষার বাস্তব ফলাফল (`data/phase4_benchmark_results.json`) সারণি ৩ ও ৪-এ উপস্থাপন করা হলো:

**সারণি ৩: মাল্টি-নোড অ্যাবলেশন স্টাডি ও পারফরম্যান্স বেঞ্চমার্ক ($N = 30$ রান, ৪-থ্রেড CPU `qwen2.5:3b`)**

| মডেল / কনফিগারেশন | গড় MTTR / ল্যাটেন্সি (`ms`) | স্ট্যান্ডার্ড ডেভিয়েশন ($\sigma$) | $p95$ ল্যাটেন্সি (`ms`) | $p99$ ল্যাটেন্সি (`ms`) | False Positive Rate (%) | স্বয়ংক্রিয় আইসোলেশন? |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| Baseline 1: Falco Rule-Only | `15.16` | `0.08` | `15.25` | `15.53` | `0.0%` | ❌ না (শুধু অ্যালার্ট) |
| Baseline 2: Falco + `qwen2.5:3b` (No MCP/RAG/Cache) | `1,961.84` | `1,565.36` | `2,041.56` | `10,229.63` | `0.0%` | ❌ না (কন্টেক্সটহীন) |
| **Proposed: `qwen2.5:3b` + MCP + RAG + Semantic Cache** | **`441.53`** | `2,167.97` | **`59.75`** ⚡ | `11,920.12` *(১ম রান)* | **`0.0%`** | ✅ **হ্যাঁ (Cross-Node ব্লকড)** |

> **বিশ্লেষণ:** প্রস্তাবিত আর্কিটেকচারে ৩০ রানের মধ্যে প্রথম রানটি কোল্ড-ক্যাশে (`11,920.12 ms`) এবং বাকি ২৯টি রান Semantic Cache-এ (`35.66 – 59.75 ms`) সম্পন্ন হওয়ায় **$p95$ ল্যাটেন্সি Baseline 2-এর (`2,041.56 ms`) তুলনায় `34.17×` দ্রুত (`59.75 ms`)** এবং গড় MTTR **`4.44×` দ্রুত (`441.53 ms`)** হয়েছে। পাশাপাশি ১০টি স্বাভাবিক ইভেন্টে False Positive Rate ছিল **`0.0%`**।

**সারণি ৪: মাল্টি-নোড স্কেলেবিলিটি ও Cross-Node Lateral Movement (১০, ৫০ ও ১০০ পড)**

| ক্লাস্টার সাইজ (Active Worker Pods) | Cross-Node ব্লক সময় (`ms`) | গড় নোড CPU ব্যবহার (%) | মোট ক্লাস্টার RAM ব্যবহার (GB) | Cross-Node প্রোব (`10.0.1.185:6379`) |
| :---: | :---: | :---: | :---: | :---: |
| **১০ পড** (`litigationmgmt` + `remittancemgmt`) | **`47.29 ms`** | `20.0%` | `30.09 GB` | ❌ **BLOCKED (Exit 143)** |
| **৫০ পড** (`litigationmgmt` + `remittancemgmt`) | **`52.16 ms`** | `21.0%` | `30.13 GB` | ❌ **BLOCKED (Exit 143)** |
| **১০০ পড** (`litigationmgmt` + `remittancemgmt`) | **`48.94 ms`** | `21.0%` | `30.13 GB` | ❌ **BLOCKED (Exit 143)** |

> **স্কেলেবিলিটি প্রমাণ:** Worker পডের সংখ্যা ১০ থেকে ১০০-তে (১০ গুণ) বৃদ্ধি পাওয়ার পরও Cilium eBPF-ভিত্তিক Cross-Node নেটওয়ার্ক আইসোলেশন সময় **`47.29 – 52.16 ms`**-এর মধ্যে স্থির ছিল ($O(1)$ স্কেলেবিলিটি) এবং ক্লাস্টারের গড় CPU ব্যবহার মাত্র `20.0% – 21.0%`-এ সীমাবদ্ধ ছিল।

**ভিজ্যুয়ালাইজেশন গ্রাফসমূহ:**
* `figures/ablation_latency.png` (৩০-রান অ্যাবলেশন ল্যাটেন্সি তুলনা)
* `figures/scalability_overhead.png` (১০/৫০/১০০ পড স্কেলেবিলিটি ও CPU ওভারহেড)

---

## ৬. সীমাবদ্ধতা ও ভবিষ্যৎ কাজ (Threats to Validity & Future Work)

1. **সিঙ্গেল-নোড বনাম মাল্টি-নোড:** বর্তমান পরীক্ষায় (Phase 2) সবগুলো ফাংশনাল টেস্ট সিঙ্গেল শেয়ার্ড VPS-এ `4 threads`-এ সম্পন্ন হয়েছে। Multi-VPS যুক্ত করার পর ডেডিকেটেড নোডে আনবায়াসড ৩০-রান বেঞ্চমার্ক চালিয়ে `p95`/`p99` ভ্যালু চূড়ান্ত করা হবে।
2. **L7 HTTP/gRPC ফিল্টারিং:** বর্তমানে Cilium `envoy.enabled=false` থাকায় L3/L4 `NetworkPolicy` ব্যবহার করা হয়েছে; ভবিষ্যতে L7 HTTP পে-লোড ফিল্টারিংয়ের জন্য Envoy প্রক্সি সক্রিয় করা যেতে পারে।
3. **মাল্টি-মডেল তুলনা:** `qwen2.5:3b`-এর পাশাপাশি `phi3.5:mini` ও `7B` মডেলের তুলনামূলক অ্যাবলেশন স্টাডি Phase 4-এ যুক্ত হবে।

---

## ৭. উপসংহার (Conclusion)

এই গবেষণায় প্রমাণিত হয়েছে যে, ব্যয়বহুল GPU বা ক্লাউড-নির্ভর LLM ছাড়াই কেবল eBPF (Cilium, Tetragon, Falco), Model Context Protocol (MCP) এবং CPU-অপ্টিমাইজড Small Language Model ব্যবহার করে Kubernetes ক্লাস্টারে রিয়েল-টাইম, নিরাপদ এবং স্বয়ংক্রিয় জিরো-ডে ডিফেন্স অর্জন করা সম্ভব। Tetragon-এর `< 50 ms` কার্নেল-লেভেল `SIGKILL`, Semantic Cache-এর `46.82 – 53.80 ms` ফাস্ট-পাথ, এবং কঠোর Self-DoS গার্ড একত্রে এই ফ্রেমওয়ার্কটিকে প্রোডাকশন ক্লাউড-নেটিভ পরিবেশের জন্য অত্যন্ত কার্যকর ও বাস্তবসম্মত করে তুলেছে।

---

## তথ্যসূত্র (References)

1. *C-Shield: LLM-Enhanced Cybersecurity Platform for Intrusion Detection in Kubernetes Clusters*, ResearchGate, 2026. [Link](https://www.researchgate.net/publication/403437930_C-Shield_LLM-Enhanced_Cybersecurity_Platform_for_Intrusion_Detection_in_Kubernetes_Clusters)
2. *AI-Enhanced Runtime Security for Kubernetes: Real-time Threat Detection with eBPF Telemetry and Ensemble Learning*, ResearchGate, 2026. [Link](https://www.researchgate.net/publication/395702190_AI-Enhanced_Runtime_Security_for_Kubernetes_Real-time_Threat_Detection_with_eBPF_Telemetry_and_Ensemble_Learning)
3. *Kubernetes Runtime Security Framework: Integrated Detection and Automated Remediation*, WJAETS, 2025. [Link](https://wjaets.com/sites/default/files/fulltext_pdf/WJAETS-2025-1091.pdf)
4. *Comparative Analysis of eBPF Tools in Monitoring and Threat Detection on Kubernetes*, SciTePress, 2025. [Link](https://www.scitepress.org/Papers/2025/142727/142727.pdf)
5. *An In-Depth Analysis of eBPF-Based System Security Tools in Cloud-Native Environments*, ResearchGate, 2026. [Link](https://www.researchgate.net/publication/395225966_An_In-Depth_Analysis_of_eBPF-Based_System_Security_Tools_in_Cloud-Native_Environments)
6. *Securing the Model Context Protocol (MCP): Risks, Controls, and Governance*, arXiv:2511.20920, 2025. [Link](https://arxiv.org/html/2511.20920v1)
7. *A First Look at the Security Issues in the Model Context Protocol Ecosystem*, DSN 2026 / arXiv:2510.16558, 2026. [Link](https://arxiv.org/abs/2510.16558)
8. *A Proactive Framework for Detecting and Preventing Zero-Day Attacks in Modern Network Environments*, ResearchGate, 2026. [Link](https://www.researchgate.net/publication/416590016_A_Proactive_Framework_for_Detecting_and_Preventing_Zero-Day_Attacks_in_Modern_Network_Environments)
9. *Benchmarking Deep Learning Architectures for Real-Time Intrusion Detection in Kubernetes*, Semantic Scholar, 2026. [Link](https://pdfs.semanticscholar.org/d23c/bf96fc7470c50d415e98777d1001a6705a0b.pdf)
10. *Cross Container Attacks: The Bewildered eBPF on Clouds*, USENIX Security Symposium. [Link](https://www.usenix.org/conference/usenixsecurity23/presentation/he)
11. *BeeBox: Hardening BPF against Transient Execution Attacks*, USENIX Security Symposium. [Link](https://www.usenix.org/conference/usenixsecurity24/presentation/jin)
12. Abdennebi, A., et al., *Sec-Llama: A compact fine-tuned LLM for network intrusion detection in Kubernetes clusters*, IEEE ICMLCN, 2025.
13. Kalafatidis, S., et al., *LLM-Enhanced Intrusion Detection for Containerized Applications: A Two-Tier Strategy for SDN and Kubernetes Environments*, Springer / ARES Workshops, 2025.
14. *Semantic Caching for Low-Latency LLM Serving in Continuous Embedding Spaces*, IEEE/ACM INFOCOM & MobiHoc Literature Track, arXiv, 2025–2026.
