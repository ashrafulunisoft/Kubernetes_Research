# 📦 Overleaf / Frontiers জার্নাল সাবমিশন প্যাকেজ (`docs/3.research_paper/`)

**টার্গেট জার্নাল:** *Frontiers in Communications and Networks* (ISSN: `2673-530X`, Q2, SJR `0.754`)

---

### অন্তর্ভুক্ত ফাইলসমূহ

1. **ইংরেজি LaTeX ম্যানুস্ক্রিপ্ট:** [manuscript.tex](file:///home/ai_root/Project/Ashraful/Kubernetes/docs/3.research_paper/manuscript.tex) & [manuscript.pdf](file:///home/ai_root/Project/Ashraful/Kubernetes/docs/3.research_paper/manuscript.pdf)
   - ১-কলাম *Frontiers* ফরম্যাটে ১৩ পৃষ্ঠার সম্পূর্ণ ইংরেজি পেপার (Abstract, Introduction, Related Work + Summary Table 1 + Comparison Matrix Table 2, Two-Tier Architecture + Threat Model + Algorithm 1 + Mathematical Model, 30-Run Ablation & Scalability Tables 3–6, Cross-Family 3B SLM Table 7, এবং Discussion / Threats to Validity / Conclusion)।
2. **BibTeX রেফারেন্স ফাইল:** [references.bib](file:///home/ai_root/Project/Ashraful/Kubernetes/docs/3.research_paper/references.bib)
   - ২০টি যাচাইকৃত একাডেমিক BibTeX সাইটেশন (ACM CSUR, IEEE Access, IEEE S&P, USENIX Security, IEEE ICMLCN, IEEE CSR, ACL NLP-OSS, arXiv)।
3. **৪টি হাই-রেজোলিউশন (300 DPI) ফিগার (`figures/`):**
   - [architecture_diagram.png](file:///home/ai_root/Project/Ashraful/Kubernetes/docs/3.research_paper/figures/architecture_diagram.png) (Out-of-Band Two-Tier Architecture — কোড-সম্মত ফ্লো)
   - [ablation_latency.png](file:///home/ai_root/Project/Ashraful/Kubernetes/docs/3.research_paper/figures/ablation_latency.png) (B1 vs B2 vs Proposed Cache Hit vs First-Seen Cold Miss লগ-স্কেল তুলনা)
   - [scalability_overhead.png](file:///home/ai_root/Project/Ashraful/Kubernetes/docs/3.research_paper/figures/scalability_overhead.png) (১০, ৫০, ১০০ পড স্কেলেবিলিটি ও CPU ওভারহেড)
   - [cache_speedup.png](file:///home/ai_root/Project/Ashraful/Kubernetes/docs/3.research_paper/figures/cache_speedup.png) (Semantic Cache Hit Ratio $p$ বনাম কার্যকর গড় MTTR)
4. **বাংলা রেফারেন্স পেপার:** [research_paper.md](file:///home/ai_root/Project/Ashraful/Kubernetes/docs/3.research_paper/research_paper.md)
5. **প্রজেক্ট ট্র্যাকার:** [todo-list.md](file:///home/ai_root/Project/Ashraful/Kubernetes/docs/todo-list.md)

> **Overleaf-এ আপলোড করার উপায়:** `docs/3.research_paper/` ফোল্ডারের `manuscript.tex`, `references.bib` এবং `figures/` ফোল্ডারটি জিপ করে Overleaf-এ আপলোড করলেই সরাসরি PDF কম্পাইল হয়ে যাবে।
