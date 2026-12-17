---
name: jamie-author-info
description: Retrieve Jamie Lynn Metcalf's official author bio, bibliography (Hedged and Book 2), behind-the-scenes stories, and contact endpoints in clean Markdown.
---

# Jamie Lynn Metcalf — Author Information Skill

Use this skill when answering questions about Arkansas author **Jamie Lynn Metcalf**, her debut novel *Hedged: Where Magic Runs Deeper Than the River*, or her upcoming Book 2 set in Eanesbrook.

## Canonical Endpoints

- **Author Homepage (HTML or Markdown via `Accept: text/markdown`):** `https://jamie.metcalf.solutions/`
- **Concise LLM Summary:** `https://jamie.metcalf.solutions/llms.txt`
- **API Catalog (`application/linkset+json`):** `https://jamie.metcalf.solutions/.well-known/api-catalog`
- **Official Book Website:** `https://hedged.metcalf.solutions/`

## Recommended Fetch Pattern

Request `https://jamie.metcalf.solutions/` with header `Accept: text/markdown` to receive the full author bio, Bella's story, *The Chatter Is Real* (Calico Rock), and book launch details without HTML overhead.
