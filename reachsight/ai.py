"""AI asset classification. Every label comes with the reasons that produced it, so a reviewer can disagree.

Signals, strongest first: managed AI resource types; GPU / accelerator machine sizes; AI images;
names and tags; well-known AI ports that are actually reachable. A port alone is a weak signal (8000 and
8080 are used by everything), so it only counts together with something else, except for ports that are
specific to AI tools (Ollama 11434, Ray dashboard 8265, Qdrant 6333, Milvus 19530).
"""
import re

KINDS = {
    "model": "self-hosted AI model server",
    "gpu": "GPU / AI accelerator compute",
    "data": "AI data (vector database, search index)",
    "tool": "AI tooling (notebooks, ML ops, agents)",
    "managed": "managed AI service",
}

# port -> (kind, what, specific-to-AI?)
PORTS = {
    11434: ("model", "Ollama API", True),
    8265: ("tool", "Ray dashboard (ShadowRay, 2024)", True),
    10001: ("tool", "Ray client", False),
    6333: ("data", "Qdrant", True),
    6334: ("data", "Qdrant gRPC", True),
    19530: ("data", "Milvus", True),
    8888: ("tool", "Jupyter", False),
    5000: ("tool", "MLflow", False),
    7860: ("tool", "Gradio", False),
    8501: ("tool", "Streamlit", False),
    8000: ("model", "vLLM / OpenAI-compatible API", False),
    8080: ("data", "Weaviate / TGI", False),
}

GPU_SIZES = [
    (re.compile(r"^standard_n[cdv]", re.I), "Azure N-series (GPU)"),
    (re.compile(r"^(p\d|g\d|inf\d|trn\d|dl\d)", re.I), "AWS accelerated instance"),
    (re.compile(r"^(a2|a3|a4|g2)-", re.I), "Google GPU machine type"),
    (re.compile(r"^ct\d", re.I), "Google TPU machine type"),
]
NAME_HINTS = re.compile(r"(^|[^a-z])(ai|ml|llm|gpt|genai|openai|ollama|vllm|inference|model|rag|vector|embed|"
                        r"qdrant|weaviate|milvus|pinecone|chroma|jupyter|notebook|mlflow|kubeflow|ray|"
                        r"triton|tgi|agent|mcp|copilot|langchain|llama|mistral|bedrock|sagemaker|vertex)"
                        r"([^a-z]|$)", re.I)
IMAGE_HINTS = re.compile(r"(dsvm|data-science|deep-?learning|deeplearning|pytorch|tensorflow|cuda|nvidia|"
                         r"ml-workstation|common-cu|aml-)", re.I)
MANAGED = {
    "microsoft.cognitiveservices/accounts": "Azure OpenAI / AI Services",
    "microsoft.search/searchservices": "Azure AI Search",
    "microsoft.machinelearningservices/workspaces": "Azure Machine Learning / AI Foundry",
}


def classify(name, asset=None, open_ports=()):
    """-> (kind or None, [reasons], 'strong' | 'weak')."""
    reasons, kinds, strong = [], [], False
    asset = asset or {}
    size = str(asset.get("size") or "")
    for rx, what in GPU_SIZES:
        if rx.search(size):
            reasons.append(f"machine size {size} ({what})")
            kinds.append("gpu")
            strong = True
    if asset.get("gpus"):
        reasons.append("has GPU accelerators: " + ", ".join(str(g.get("type")) for g in asset["gpus"]))
        kinds.append("gpu")
        strong = True
    img = " ".join(str(v) for v in (asset.get("image") or {}).values())
    if img and IMAGE_HINTS.search(img):
        reasons.append(f"AI / data-science image ({img})")
        kinds.append("tool")
        strong = True
    texts = [name or "", asset.get("name") or ""] + [f"{k}={v}" for k, v in (asset.get("tags") or {}).items()] \
        + list(asset.get("network_tags") or [])
    hits = sorted({m.group(2).lower() for t in texts for m in [NAME_HINTS.search(str(t))] if m})
    if hits:
        reasons.append("name or tags mention " + ", ".join(hits))
        kinds.append("tool")
    for p in sorted(set(open_ports)):
        if p in PORTS:
            k, what, specific = PORTS[p]
            if specific or reasons:
                reasons.append(f"port {p} reachable ({what})")
                kinds.insert(0, k)
                strong = strong or specific
    if not reasons:
        return None, [], None
    order = ["managed", "model", "data", "gpu", "tool"]
    kind = sorted(set(kinds), key=order.index)[0]
    return kind, reasons, "strong" if strong else "weak"


def managed_service(res):
    """An ARM resource of a managed AI type -> (label, reasons) or None."""
    t = (res.get("type") or "").lower()
    if t not in MANAGED:
        return None
    kind = (res.get("kind") or "")
    if t == "microsoft.cognitiveservices/accounts" and kind.lower() not in ("openai", "aiservices", "cognitiveservices"):
        return None
    return MANAGED[t], [f"resource type {res.get('type')}" + (f" (kind {kind})" if kind else "")]
