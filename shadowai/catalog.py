"""Catalog of AI services and the network indicators used to recognise them.

Risk tiers are *default audit heuristics* (jurisdiction, consumer vs enterprise
posture, type of data typically shared). They are a starting point for the
auditor, not a legal assessment; override them with --catalog-extra.
"""
from __future__ import annotations

import json
import re

# category -> default activity
CATEGORY_ACTIVITY = {
    "chat": "chat", "coding": "coding", "image": "image", "video": "video",
    "audio": "audio", "meeting": "meeting", "writing": "writing",
    "translation": "translation", "search": "search", "productivity": "productivity",
    "agents": "agents", "api_platform": "api", "cloud_ai": "api",
    "dev_infra": "dev_infra", "local_models": "model_download",
    "integrity": "integrity", "extension": "chat", "nocode": "app_building", "uncatalogued": "unknown",
}
TAG_ACTIVITY = {"api": "api", "dev": "api", "upload": "upload", "auth": "auth",
                "bg": "background", "info": "browse", "code": "coding",
                "chat": "chat", "agents": "agents", "dl": "model_download",
                "image": "image", "video": "video", "audio": "audio"}


class Service:
    __slots__ = ("name", "vendor", "category", "risk", "reason", "origin", "domains", "dynamic")

    def __init__(self, name, vendor, category, risk, reason, origin, domains=(), dynamic=False):
        self.name, self.vendor, self.category = name, vendor, category
        self.risk, self.reason, self.origin = risk, reason, origin
        self.domains = list(domains)
        self.dynamic = dynamic

    def __repr__(self):
        return f"Service({self.name!r})"


# (name, vendor, category, risk, reason, origin, "domain[:tag] ...")
_RAW = [
    # ---- General-purpose assistants -------------------------------------------------
    ("ChatGPT", "OpenAI", "chat", "medium", "consumer", "US",
     "chatgpt.com chat.openai.com chat.com oaiusercontent.com:upload oaistatic.com:bg "
     "auth.openai.com:auth auth0.openai.com:auth openai.com:info ab.chatgpt.com:bg "
     "operator.chatgpt.com:agents help.openai.com:info"),
    ("OpenAI API", "OpenAI", "api_platform", "medium", "api", "US",
     "api.openai.com:api platform.openai.com:dev"),
    ("OpenAI Codex", "OpenAI", "coding", "medium", "source_code", "US", ""),
    ("Sora", "OpenAI", "video", "medium", "media", "US", "sora.com sora.chatgpt.com videos.openai.com"),
    ("Claude", "Anthropic", "chat", "medium", "consumer", "US",
     "claude.ai claude.com:info anthropic.com:info claudeusercontent.com:bg"),
    ("Claude API", "Anthropic", "api_platform", "medium", "api", "US",
     "api.anthropic.com:api console.anthropic.com:dev platform.claude.com:dev"),
    ("Claude Code", "Anthropic", "coding", "medium", "source_code", "US", ""),
    ("Google Gemini", "Google", "chat", "medium", "consumer", "US",
     "gemini.google.com bard.google.com gemini.google"),
    ("Gemini API / AI Studio", "Google", "api_platform", "medium", "api", "US",
     "generativelanguage.googleapis.com:api aistudio.google.com:dev makersuite.google.com:dev "
     "ai.google.dev:info ai.dev:info"),
    ("NotebookLM", "Google", "productivity", "medium", "consumer", "US",
     "notebooklm.google.com notebooklm.google"),
    ("Google Vertex AI", "Google", "cloud_ai", "low", "enterprise", "US", "aiplatform.googleapis.com:api"),
    ("Gemini Code Assist / CLI", "Google", "coding", "medium", "source_code", "US",
     "cloudcode-pa.googleapis.com:code cloudaicompanion.googleapis.com:code jules.google.com:code jules.google:code"),
    ("Google Labs (Flow / Whisk / ImageFX)", "Google", "image", "medium", "media", "US", "labs.google labs.google.com"),
    ("Microsoft Copilot", "Microsoft", "chat", "medium", "consumer", "US",
     "copilot.microsoft.com copilot.cloud.microsoft copilot.com sydney.bing.com edgeservices.bing.com"),
    ("Azure OpenAI / Azure AI", "Microsoft", "cloud_ai", "low", "enterprise", "US",
     "openai.azure.com:api cognitiveservices.azure.com:api services.ai.azure.com:api ai.azure.com:dev oai.azure.com:dev"),
    ("GitHub Copilot", "Microsoft / GitHub", "coding", "medium", "source_code", "US",
     "githubcopilot.com:code copilot-proxy.githubusercontent.com:code "
     "copilot-telemetry.githubusercontent.com:bg copilot.github.com:info"),
    ("Microsoft Designer", "Microsoft", "image", "low", "media", "US", "designer.microsoft.com"),
    ("Amazon Bedrock", "Amazon", "cloud_ai", "low", "enterprise", "US", ""),
    ("Amazon Q Developer / CodeWhisperer", "Amazon", "coding", "medium", "source_code", "US", "partyrock.aws"),
    ("Perplexity", "Perplexity AI", "search", "medium", "consumer", "US", "perplexity.ai pplx.ai"),
    ("Grok", "xAI", "chat", "medium", "consumer", "US", "grok.com x.ai api.x.ai:api grok.x.com"),
    ("Meta AI", "Meta", "chat", "medium", "consumer", "US", "meta.ai llama.com:info"),
    ("Mistral / Le Chat", "Mistral AI", "chat", "medium", "consumer", "EU",
     "mistral.ai chat.mistral.ai api.mistral.ai:api codestral.mistral.ai:code console.mistral.ai:dev"),
    ("Poe", "Quora", "chat", "medium", "aggregator", "US", "poe.com poecdn.net:bg"),
    ("You.com", "You.com", "search", "medium", "consumer", "US", "you.com"),
    ("Pi", "Inflection AI", "chat", "medium", "consumer", "US", "pi.ai inflection.ai"),
    ("Character.AI", "Character Technologies", "chat", "medium", "consumer", "US", "character.ai c.ai"),
    ("Replika", "Luka", "chat", "medium", "consumer", "US", "replika.com replika.ai"),
    ("Cohere", "Cohere", "api_platform", "medium", "api", "CA",
     "cohere.com cohere.ai api.cohere.com:api api.cohere.ai:api coral.cohere.com:chat"),
    ("Duck.ai", "DuckDuckGo", "chat", "low", "consumer", "US", "duck.ai"),
    ("Venice AI", "Venice", "chat", "medium", "consumer", "US", "venice.ai"),
    ("LMArena", "LMArena", "chat", "medium", "aggregator", "US", "lmarena.ai chat.lmsys.org"),
    ("Phind", "Phind", "search", "medium", "consumer", "US", "phind.com"),
    ("Genspark", "Genspark", "agents", "medium", "consumer", "US", "genspark.ai"),
    # ---- PRC-jurisdiction services ---------------------------------------------------
    ("DeepSeek", "DeepSeek", "chat", "high", "prc", "CN", "deepseek.com chat.deepseek.com api.deepseek.com:api"),
    ("Qwen / Tongyi", "Alibaba", "chat", "high", "prc", "CN",
     "tongyi.aliyun.com qianwen.aliyun.com tongyi.com qwen.ai chat.qwen.ai dashscope.aliyuncs.com:api"),
    ("Kimi", "Moonshot AI", "chat", "high", "prc", "CN", "kimi.moonshot.cn moonshot.cn kimi.com kimi.ai"),
    ("Doubao", "ByteDance", "chat", "high", "prc", "CN", "doubao.com volces.com:api volcengineapi.com:api"),
    ("ERNIE Bot", "Baidu", "chat", "high", "prc", "CN", "yiyan.baidu.com ernie.baidu.com qianfan.baidubce.com:api"),
    ("Zhipu / ChatGLM", "Zhipu AI", "chat", "high", "prc", "CN", "chatglm.cn bigmodel.cn z.ai"),
    ("Tencent Yuanbao", "Tencent", "chat", "high", "prc", "CN", "yuanbao.tencent.com hunyuan.tencent.com"),
    ("MiniMax / Hailuo", "MiniMax", "video", "high", "prc", "CN", "minimax.io minimaxi.com hailuoai.com hailuoai.video"),
    ("Manus", "Butterfly Effect", "agents", "high", "prc", "CN/SG", "manus.im manus.ai"),
    ("Kling AI", "Kuaishou", "video", "high", "prc", "CN", "klingai.com kling.ai"),
    ("Trae IDE", "ByteDance", "coding", "high", "prc", "CN/SG", "trae.ai trae.cn"),
    ("SeaArt", "SeaArt", "image", "high", "prc", "CN/SG", "seaart.ai"),
    ("PixVerse", "PixVerse", "video", "high", "prc", "CN/SG", "pixverse.ai"),
    # ---- Model APIs, routers and inference platforms ---------------------------------
    ("OpenRouter", "OpenRouter", "api_platform", "medium", "aggregator", "US", "openrouter.ai"),
    ("Hugging Face", "Hugging Face", "api_platform", "medium", "local", "US",
     "huggingface.co hf.co hf.space cdn-lfs.huggingface.co:dl cdn-lfs.hf.co:dl "
     "api-inference.huggingface.co:api router.huggingface.co:api"),
    ("Together AI", "Together", "api_platform", "medium", "api", "US", "together.ai together.xyz api.together.xyz:api"),
    ("Groq", "Groq", "api_platform", "medium", "api", "US", "groq.com api.groq.com:api console.groq.com:dev"),
    ("Fireworks AI", "Fireworks", "api_platform", "medium", "api", "US", "fireworks.ai api.fireworks.ai:api"),
    ("Replicate", "Replicate", "api_platform", "medium", "api", "US", "replicate.com api.replicate.com:api replicate.delivery:bg"),
    ("Cerebras", "Cerebras", "api_platform", "medium", "api", "US", "cerebras.ai api.cerebras.ai:api"),
    ("DeepInfra", "DeepInfra", "api_platform", "medium", "api", "US", "deepinfra.com"),
    ("Novita AI", "Novita", "api_platform", "medium", "api", "US", "novita.ai"),
    ("SambaNova", "SambaNova", "api_platform", "medium", "api", "US", "sambanova.ai"),
    ("fal.ai", "fal", "api_platform", "medium", "api", "US", "fal.ai fal.run:api fal.media:bg"),
    ("Baseten", "Baseten", "api_platform", "medium", "api", "US", "baseten.co"),
    ("RunPod", "RunPod", "api_platform", "medium", "api", "US", "runpod.io runpod.ai runpod.net"),
    ("Voyage AI", "MongoDB", "api_platform", "medium", "api", "US", "voyageai.com"),
    ("AssemblyAI", "AssemblyAI", "audio", "medium", "api", "US", "assemblyai.com"),
    ("Deepgram", "Deepgram", "audio", "medium", "api", "US", "deepgram.com"),
    # ---- Local models -----------------------------------------------------------------
    ("Ollama", "Ollama", "local_models", "medium", "local", "US", "ollama.com ollama.ai registry.ollama.ai:dl"),
    ("LM Studio", "Element Labs", "local_models", "medium", "local", "US", "lmstudio.ai"),
    ("GPT4All", "Nomic", "local_models", "medium", "local", "US", "gpt4all.io"),
    ("Jan", "Menlo Research", "local_models", "medium", "local", "SG", "jan.ai"),
    ("Civitai", "Civitai", "local_models", "medium", "local", "US", "civitai.com"),
    # ---- Coding assistants ------------------------------------------------------------
    ("Cursor", "Anysphere", "coding", "medium", "source_code", "US", "cursor.com cursor.sh cursorapi.com cursor-cdn.com:bg"),
    ("Windsurf / Codeium", "Cognition", "coding", "medium", "source_code", "US", "codeium.com windsurf.com windsurf.ai codeiumdata.com"),
    ("Devin", "Cognition", "coding", "medium", "source_code", "US", "devin.ai cognition.ai:info"),
    ("Tabnine", "Tabnine", "coding", "medium", "source_code", "IL", "tabnine.com"),
    ("Replit", "Replit", "nocode", "medium", "nocode", "US", "replit.com repl.co replit.dev replit.app"),
    ("Sourcegraph Cody / Amp", "Sourcegraph", "coding", "medium", "source_code", "US", "sourcegraph.com ampcode.com"),
    ("JetBrains AI", "JetBrains", "coding", "medium", "source_code", "CZ", "jetbrains.ai"),
    ("v0", "Vercel", "nocode", "medium", "nocode", "US", "v0.dev v0.app"),
    ("Bolt.new", "StackBlitz", "nocode", "medium", "nocode", "US", "bolt.new"),
    ("Lovable", "Lovable", "nocode", "medium", "nocode", "SE", "lovable.dev lovable.app"),
    ("Base44", "Wix", "nocode", "medium", "nocode", "IL", "base44.com"),
    ("Continue", "Continue", "coding", "medium", "source_code", "US", "continue.dev"),
    ("Cline", "Cline", "coding", "medium", "source_code", "US", "cline.bot"),
    ("Augment Code", "Augment", "coding", "medium", "source_code", "US", "augmentcode.com"),
    ("Qodo", "Qodo", "coding", "medium", "source_code", "IL", "qodo.ai codium.ai"),
    ("Warp", "Warp", "coding", "medium", "source_code", "US", "warp.dev"),
    ("Kiro", "Amazon", "coding", "medium", "source_code", "US", "kiro.dev"),
    ("Blackbox AI", "Blackbox", "coding", "medium", "source_code", "US", "blackbox.ai"),
    ("Supermaven", "Supermaven", "coding", "medium", "source_code", "US", "supermaven.com"),
    ("Factory", "Factory", "coding", "medium", "source_code", "US", "factory.ai"),
    # ---- Image ------------------------------------------------------------------------
    ("Midjourney", "Midjourney", "image", "medium", "media", "US", "midjourney.com"),
    ("Leonardo AI", "Canva", "image", "medium", "media", "AU", "leonardo.ai"),
    ("Stability AI", "Stability AI", "image", "medium", "media", "UK", "stability.ai dreamstudio.ai clipdrop.co"),
    ("Ideogram", "Ideogram", "image", "medium", "media", "CA", "ideogram.ai"),
    ("Adobe Firefly", "Adobe", "image", "low", "media", "US", "firefly.adobe.com"),
    ("Playground", "Playground", "image", "medium", "media", "US", "playground.com playgroundai.com"),
    ("Krea", "Krea", "image", "medium", "media", "US", "krea.ai"),
    ("NightCafe", "NightCafe", "image", "medium", "media", "AU", "nightcafe.studio"),
    ("Lexica", "Lexica", "image", "medium", "media", "US", "lexica.art"),
    ("OpenArt", "OpenArt", "image", "medium", "media", "US", "openart.ai"),
    ("getimg.ai", "getimg", "image", "medium", "media", "PL", "getimg.ai"),
    ("Recraft", "Recraft", "image", "medium", "media", "UK", "recraft.ai"),
    ("FLUX / Black Forest Labs", "Black Forest Labs", "image", "medium", "media", "DE", "bfl.ai blackforestlabs.ai"),
    ("Tensor.Art", "Tensor.Art", "image", "medium", "media", "SG", "tensor.art"),
    ("Magnific", "Freepik", "image", "medium", "media", "ES", "magnific.ai"),
    ("Higgsfield", "Higgsfield", "video", "medium", "media", "US", "higgsfield.ai"),
    ("remove.bg", "Canva", "image", "low", "media", "AT", "remove.bg"),
    # ---- Video ------------------------------------------------------------------------
    ("Runway", "Runway", "video", "medium", "media", "US", "runwayml.com"),
    ("Pika", "Pika", "video", "medium", "media", "US", "pika.art"),
    ("Luma Dream Machine", "Luma AI", "video", "medium", "media", "US", "lumalabs.ai"),
    ("HeyGen", "HeyGen", "video", "medium", "media", "US", "heygen.com"),
    ("Synthesia", "Synthesia", "video", "medium", "media", "UK", "synthesia.io"),
    ("D-ID", "D-ID", "video", "medium", "media", "IL", "d-id.com"),
    ("InVideo", "InVideo", "video", "medium", "media", "US", "invideo.io"),
    ("Descript", "Descript", "video", "medium", "media", "US", "descript.com"),
    ("Opus Clip", "Opus", "video", "medium", "media", "US", "opus.pro"),
    ("Hedra", "Hedra", "video", "medium", "media", "US", "hedra.com"),
    ("Kaiber", "Kaiber", "video", "medium", "media", "US", "kaiber.ai"),
    ("Captions", "Captions", "video", "medium", "media", "US", "captions.ai"),
    ("Viggle", "Viggle", "video", "medium", "media", "CA", "viggle.ai"),
    # ---- Audio / voice ----------------------------------------------------------------
    ("ElevenLabs", "ElevenLabs", "audio", "medium", "media", "US", "elevenlabs.io"),
    ("Suno", "Suno", "audio", "medium", "media", "US", "suno.com suno.ai"),
    ("Udio", "Udio", "audio", "medium", "media", "US", "udio.com"),
    ("PlayHT", "PlayHT", "audio", "medium", "media", "US", "play.ht"),
    ("Murf", "Murf", "audio", "medium", "media", "US", "murf.ai"),
    ("Speechify", "Speechify", "audio", "medium", "media", "US", "speechify.com"),
    ("Resemble AI", "Resemble", "audio", "medium", "media", "US", "resemble.ai"),
    # ---- Meeting recorders ------------------------------------------------------------
    ("Otter.ai", "Otter", "meeting", "high", "recording", "US", "otter.ai"),
    ("Fireflies.ai", "Fireflies", "meeting", "high", "recording", "US", "fireflies.ai"),
    ("Fathom", "Fathom", "meeting", "high", "recording", "US", "fathom.video"),
    ("tl;dv", "tldx", "meeting", "high", "recording", "DE", "tldv.io"),
    ("Read AI", "Read AI", "meeting", "high", "recording", "US", "read.ai"),
    ("Krisp", "Krisp", "meeting", "high", "recording", "US", "krisp.ai"),
    ("Granola", "Granola", "meeting", "high", "recording", "US", "granola.ai granola.so"),
    ("Avoma", "Avoma", "meeting", "high", "recording", "US", "avoma.com"),
    ("MeetGeek", "MeetGeek", "meeting", "high", "recording", "RO", "meetgeek.ai"),
    ("Supernormal", "Supernormal", "meeting", "high", "recording", "US", "supernormal.com"),
    ("Sembly", "Sembly", "meeting", "high", "recording", "US", "sembly.ai"),
    ("Tactiq", "Tactiq", "meeting", "high", "recording", "AU", "tactiq.io"),
    ("Bluedot", "Bluedot", "meeting", "high", "recording", "US", "bluedothq.com"),
    # ---- Writing / translation --------------------------------------------------------
    ("Grammarly", "Grammarly", "writing", "medium", "consumer", "US", "grammarly.com grammarly.io grammarly.net"),
    ("QuillBot", "Learneo", "writing", "medium", "consumer", "US", "quillbot.com"),
    ("Jasper", "Jasper", "writing", "medium", "consumer", "US", "jasper.ai"),
    ("Copy.ai", "Copy.ai", "writing", "medium", "consumer", "US", "copy.ai"),
    ("Writesonic", "Writesonic", "writing", "medium", "consumer", "US", "writesonic.com"),
    ("Rytr", "Rytr", "writing", "medium", "consumer", "US", "rytr.me"),
    ("Wordtune", "AI21 Labs", "writing", "medium", "consumer", "IL", "wordtune.com ai21.com"),
    ("Sudowrite", "Sudowrite", "writing", "medium", "consumer", "US", "sudowrite.com"),
    ("Writer", "Writer", "writing", "low", "enterprise", "US", "writer.com"),
    ("LanguageTool", "Learneo", "writing", "medium", "consumer", "DE", "languagetool.org"),
    ("DeepL", "DeepL", "translation", "medium", "consumer", "DE", "deepl.com"),
    # ---- Research / documents / productivity ------------------------------------------
    ("Gamma", "Gamma", "productivity", "medium", "consumer", "US", "gamma.app"),
    ("Tome", "Tome", "productivity", "medium", "consumer", "US", "tome.app"),
    ("Beautiful.ai", "Beautiful.ai", "productivity", "medium", "consumer", "US", "beautiful.ai"),
    ("ChatPDF", "ChatPDF", "productivity", "medium", "consumer", "DE", "chatpdf.com"),
    ("Humata", "Humata", "productivity", "medium", "consumer", "US", "humata.ai"),
    ("Julius AI", "Julius", "productivity", "medium", "consumer", "US", "julius.ai"),
    ("Elicit", "Elicit", "search", "medium", "consumer", "US", "elicit.com elicit.org"),
    ("Consensus", "Consensus", "search", "medium", "consumer", "US", "consensus.app"),
    ("Scite", "Research Solutions", "search", "medium", "consumer", "US", "scite.ai"),
    ("SciSpace", "SciSpace", "search", "medium", "consumer", "US", "scispace.com typeset.io"),
    ("Exa", "Exa", "search", "medium", "api", "US", "exa.ai"),
    ("Tavily", "Tavily", "search", "medium", "api", "US", "tavily.com"),
    ("Mem", "Mem Labs", "productivity", "medium", "consumer", "US", "mem.ai"),
    ("Taskade", "Taskade", "productivity", "medium", "consumer", "US", "taskade.com"),
    ("Glean", "Glean", "productivity", "low", "enterprise", "US", "glean.com"),
    ("Harvey", "Harvey", "productivity", "low", "enterprise", "US", "harvey.ai"),
    ("Uizard", "Miro", "productivity", "medium", "consumer", "DK", "uizard.io"),
    # ---- Browser extensions / sidebars that read page content -------------------------
    ("Monica", "Monica", "extension", "high", "extension", "SG", "monica.im"),
    ("Sider", "Sider", "extension", "high", "extension", "US", "sider.ai"),
    ("Merlin", "Foyer", "extension", "high", "extension", "US", "getmerlin.in"),
    ("MaxAI", "MaxAI", "extension", "high", "extension", "US", "maxai.me maxai.co"),
    ("HARPA AI", "HARPA", "extension", "high", "extension", "FI", "harpa.ai"),
    ("Liner", "Liner", "extension", "high", "extension", "US", "getliner.com"),
    # ---- Agents / automation ----------------------------------------------------------
    ("Lindy", "Lindy", "agents", "medium", "consumer", "US", "lindy.ai"),
    ("Relevance AI", "Relevance AI", "agents", "medium", "consumer", "AU", "relevanceai.com"),
    ("CrewAI", "CrewAI", "agents", "medium", "api", "US", "crewai.com"),
    ("Dify", "LangGenius", "agents", "medium", "api", "US", "dify.ai"),
    ("Flowise", "Flowise", "agents", "medium", "api", "US", "flowiseai.com"),
    ("AgentGPT", "Reworkd", "agents", "medium", "consumer", "CA", "reworkd.ai"),
    ("E2B", "E2B", "agents", "medium", "api", "US", "e2b.dev"),
    # ---- No-code / low-code AI builders and automation ---------------------------------
    ("Emergent", "Emergent", "nocode", "medium", "nocode", "US", "emergent.sh"),
    ("Firebase Studio", "Google", "nocode", "medium", "nocode", "US", "studio.firebase.google.com firebase.studio"),
    ("Anything / Create", "Create", "nocode", "medium", "nocode", "US", "create.xyz createanything.com anything.com"),
    ("Rork", "Rork", "nocode", "medium", "nocode", "US", "rork.com rork.app"),
    ("Tempo", "Tempo Labs", "nocode", "medium", "nocode", "US", "tempo.new tempolabs.ai"),
    ("Databutton", "Databutton", "nocode", "medium", "nocode", "NO", "databutton.com"),
    ("a0.dev", "a0", "nocode", "medium", "nocode", "US", "a0.dev"),
    ("Leap", "Leap", "nocode", "medium", "nocode", "US", "leap.new"),
    ("Orchids", "Orchids", "nocode", "medium", "nocode", "US", "orchids.app"),
    ("Macaly", "Macaly", "nocode", "medium", "nocode", "US", "macaly.com"),
    ("Softr", "Softr", "nocode", "medium", "nocode", "DE", "softr.io"),
    ("Glide", "Glide", "nocode", "medium", "nocode", "US", "glideapps.com"),
    ("Bubble", "Bubble", "nocode", "medium", "nocode", "US", "bubble.io"),
    ("Framer AI", "Framer", "nocode", "low", "nocode", "NL", "framer.ai"),
    ("Durable", "Durable", "nocode", "medium", "nocode", "CA", "durable.co"),
    ("10Web", "10Web", "nocode", "medium", "nocode", "US", "10web.io"),
    ("MindStudio", "MindStudio", "nocode", "medium", "nocode", "US", "mindstudio.ai"),
    ("Stack AI", "Stack AI", "nocode", "medium", "nocode", "US", "stack-ai.com stackai.com"),
    ("Chatbase", "Chatbase", "nocode", "medium", "nocode", "CA", "chatbase.co"),
    ("CustomGPT", "CustomGPT", "nocode", "medium", "nocode", "US", "customgpt.ai"),
    ("Botpress", "Botpress", "nocode", "medium", "nocode", "CA", "botpress.com botpress.cloud"),
    ("Voiceflow", "Voiceflow", "nocode", "medium", "nocode", "CA", "voiceflow.com"),
    ("Langflow", "DataStax", "nocode", "medium", "nocode", "US", "langflow.org langflow.ai"),
    ("n8n", "n8n", "nocode", "medium", "nocode", "DE", "n8n.io n8n.cloud"),
    ("Gumloop", "Gumloop", "nocode", "medium", "nocode", "US", "gumloop.com"),
    ("Bardeen", "Bardeen", "nocode", "medium", "nocode", "US", "bardeen.ai"),
    ("Relay.app", "Relay", "nocode", "medium", "nocode", "US", "relay.app"),
    ("Zapier Agents", "Zapier", "nocode", "medium", "nocode", "US", "agents.zapier.com"),
    ("Airtable AI / Omni", "Airtable", "nocode", "low", "nocode", "US", ""),
    ("Canva AI", "Canva", "image", "low", "media", "AU", ""),
    ("Figma Make", "Figma", "nocode", "low", "nocode", "US", ""),
    # ---- AI application infrastructure ------------------------------------------------
    ("LangSmith / LangChain", "LangChain", "dev_infra", "medium", "infra", "US", "langchain.com smith.langchain.com"),
    ("Langfuse", "Langfuse", "dev_infra", "medium", "infra", "DE", "langfuse.com"),
    ("LlamaIndex Cloud", "LlamaIndex", "dev_infra", "medium", "infra", "US", "llamaindex.ai"),
    ("Pinecone", "Pinecone", "dev_infra", "medium", "infra", "US", "pinecone.io"),
    ("Weaviate", "Weaviate", "dev_infra", "medium", "infra", "NL", "weaviate.io weaviate.cloud weaviate.network"),
    ("Weights & Biases", "CoreWeave", "dev_infra", "medium", "infra", "US", "wandb.ai"),
    ("Helicone", "Helicone", "dev_infra", "medium", "infra", "US", "helicone.ai"),
    ("Portkey", "Portkey", "dev_infra", "medium", "infra", "US", "portkey.ai"),
    # ---- AI detection / humanizers ----------------------------------------------------
    ("GPTZero", "GPTZero", "integrity", "low", "integrity", "US", "gptzero.me"),
    ("ZeroGPT", "ZeroGPT", "integrity", "medium", "integrity", "US", "zerogpt.com"),
    ("Undetectable AI", "Undetectable", "integrity", "medium", "integrity", "US", "undetectable.ai"),
]

# host regex -> (service name, tag)
_HOST_PATTERNS = [
    (r"^bedrock(-runtime|-agent|-agent-runtime)?(-fips)?\.[a-z0-9-]+\.amazonaws\.com$", "Amazon Bedrock", "api"),
    (r"^(codewhisperer|q)\.[a-z0-9-]+\.amazonaws\.com$", "Amazon Q Developer / CodeWhisperer", "code"),
    (r"-aiplatform\.googleapis\.com$", "Google Vertex AI", "api"),
]

# (host suffix, path regex, service, tag) - services that live under a shared host
_PATH_SERVICES = [
    ("bing.com", r"^/(chat|turing|copilot)", "Microsoft Copilot", "chat"),
    ("github.com", r"^/(copilot|features/copilot)", "GitHub Copilot", "code"),
    ("chatgpt.com", r"^/(codex|backend-api/(codex|wham))", "OpenAI Codex", "code"),
    ("duckduckgo.com", r"^/duckchat", "Duck.ai", "chat"),
    ("x.com", r"^/i/grok", "Grok", "chat"),
    ("twitter.com", r"^/i/grok", "Grok", "chat"),
    ("canva.com", r"^/(ai|magic|dream-lab|ai-image)", "Canva AI", "image"),
    ("figma.com", r"^/make", "Figma Make", "code"),
    ("zapier.com", r"^/(agents|central|ai)", "Zapier Agents", "agents"),
    ("airtable.com", r"^/(ai|omni)", "Airtable AI / Omni", "agents"),
]

# URL path regex -> activity (evidence of *what* the tool is doing)
PATH_ACTIVITIES = [
    (re.compile(r"/(v\d+(beta)?/)?(files|uploads?|attachments?)(/|\?|$)|/backend-api/files|upload_file|/convert_document|process_upload", re.I), "upload"),
    (re.compile(r"/v\d+/(images?|image-generations?)|/imagine|/generate/image", re.I), "image"),
    (re.compile(r"/v\d+/audio|/text-to-speech|/speech-to-text|/transcri", re.I), "audio"),
    (re.compile(r"/v\d+(beta)?/(chat/completions|completions|responses|messages|embeddings|models/[^/]+:(stream)?generate|engines|complete)", re.I), "api"),
    (re.compile(r"/backend-api/(f/)?conversation|/chat_conversations|/append_message|/api/chat|/completion$", re.I), "chat"),
    (re.compile(r"^/(codex|backend-api/(codex|wham))", re.I), "coding"),
    (re.compile(r"/(oauth|login|signin|sign-in|sso|authorize|auth/)", re.I), "auth"),
]

# user-agent regex -> (service override or None, activity or None, client label)
UA_RULES = [
    (re.compile(r"claude-cli|claude-code|claude_code", re.I), "Claude Code", "coding", "Claude Code CLI"),
    (re.compile(r"codex[_-]?(cli|vscode|exec)|codex_cli_rs", re.I), "OpenAI Codex", "coding", "Codex CLI"),
    (re.compile(r"GitHubCopilot|GithubCopilotChat|copilot-intellij|copilot/\d", re.I), "GitHub Copilot", "coding", "GitHub Copilot plugin"),
    (re.compile(r"GeminiCLI|gemini-cli", re.I), "Gemini Code Assist / CLI", "coding", "Gemini CLI"),
    (re.compile(r"\bCursor/|Windsurf/|\bvscode\b|Visual Studio Code|JetBrains|IntelliJ|PyCharm|\bZed/|Neovim", re.I), None, "coding", "IDE / code editor"),
    (re.compile(r"openai-python|OpenAI/Python|OpenAI/JS|openai-node|AsyncOpenAI|anthropic-sdk|Anthropic/(Python|JS)|"
                r"anthropic-(python|typescript)|google-genai-sdk|langchain|llama[-_]?index|litellm", re.I), None, "api", "AI SDK"),
    (re.compile(r"python-requests|python-httpx|python-urllib|aiohttp|\bcurl/|Wget/|Go-http-client|node-fetch|\bnode\b|"
                r"axios|okhttp|Apache-HttpClient|\bJava/|PostmanRuntime|insomnia|PowerShell|libwww-perl|undici|\bbun/|\bDeno/", re.I),
     None, "api", "script / HTTP client"),
    (re.compile(r"ChatGPT/|ChatGPT-User|com\.openai\.chat|Claude/\d|Electron", re.I), None, None, "desktop / mobile app"),
    (re.compile(r"Mozilla/|Chrome/|Safari/|Firefox/|Edg/", re.I), None, None, "web browser"),
]

# firewall application-ID names -> service (matched on alphanumeric-only, lowercase)
_APP_ALIASES = {
    "openaichatgpt": "ChatGPT", "chatgpt": "ChatGPT", "openaiapi": "OpenAI API", "openaibase": "ChatGPT",
    "openai": "ChatGPT", "claude": "Claude", "anthropic": "Claude", "googlegemini": "Google Gemini",
    "gemini": "Google Gemini", "googlebard": "Google Gemini", "bard": "Google Gemini",
    "githubcopilot": "GitHub Copilot", "microsoftcopilot": "Microsoft Copilot", "bingchat": "Microsoft Copilot",
    "bingaichat": "Microsoft Copilot", "mscopilot": "Microsoft Copilot", "copilot": "Microsoft Copilot",
    "azureopenai": "Azure OpenAI / Azure AI", "deepseek": "DeepSeek", "perplexity": "Perplexity",
    "midjourney": "Midjourney", "grammarly": "Grammarly", "huggingface": "Hugging Face",
    "characterai": "Character.AI", "quillbot": "QuillBot", "otterai": "Otter.ai", "notebooklm": "NotebookLM",
    "grok": "Grok", "mistral": "Mistral / Le Chat", "lechat": "Mistral / Le Chat", "codeium": "Windsurf / Codeium",
    "windsurf": "Windsurf / Codeium", "tabnine": "Tabnine", "cursor": "Cursor", "elevenlabs": "ElevenLabs",
    "fireflies": "Fireflies.ai", "jasper": "Jasper", "copyai": "Copy.ai", "deepl": "DeepL", "cohere": "Cohere",
    "stabilityai": "Stability AI", "runway": "Runway", "synthesia": "Synthesia", "heygen": "HeyGen",
    "bedrock": "Amazon Bedrock", "codewhisperer": "Amazon Q Developer / CodeWhisperer", "amazonq": "Amazon Q Developer / CodeWhisperer",
    "vertexai": "Google Vertex AI", "metaai": "Meta AI", "poe": "Poe", "youcom": "You.com", "ollama": "Ollama",
    "replit": "Replit", "lovable": "Lovable", "boltnew": "Bolt.new", "xai": "Grok", "doubao": "Doubao", "qwen": "Qwen / Tongyi", "tongyi": "Qwen / Tongyi", "kimi": "Kimi",
    "ernie": "ERNIE Bot", "wordtune": "Wordtune", "writesonic": "Writesonic", "leonardoai": "Leonardo AI",
    "openrouter": "OpenRouter", "manus": "Manus", "sora": "Sora", "codex": "OpenAI Codex", "claudecode": "Claude Code",
}
_EXACT_ONLY = {"poe", "bard", "kimi", "grok", "sora", "claude", "cursor", "codex", "manus", "ernie", "qwen",
               "copilot", "gemini", "runway", "jasper", "cohere", "deepl", "mistral", "openai", "replit", "ollama"}

AI_CATEGORY_RE = re.compile(
    r"gen(erative)?[\s_.-]*ai\b|artificial[\s_.-]*intelligence|\bai[\s_.-]*(and|&)?[\s_.-]*(ml|tools?|apps?|chat|assistants?|"
    r"technology|conversational|code|media|writing)|\bai/ml\b|chat[\s_-]?bots?|large[\s_-]language|\bllm\b|machine[\s_.-]learning", re.I)
AI_HOST_HINT_RE = re.compile(r"\.ai$|gpt|llm|chatbot|copilot|openai|genai|\bai\.|-ai\.|aichat|deepfake|diffusion")

_SECOND_LEVEL = {"co", "com", "org", "net", "gov", "edu", "ac", "gob", "mil"}


def registrable(host: str) -> str:
    parts = host.split(".")
    if len(parts) <= 2:
        return host
    if len(parts[-1]) == 2 and parts[-2] in _SECOND_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


class Catalog:
    def __init__(self, extra_path: str | None = None):
        self.services: dict[str, Service] = {}
        self.suffix: dict[str, tuple[Service, str | None]] = {}
        self.patterns = []
        self.path_services: dict[str, list] = {}
        self._host_cache: dict[str, tuple | None] = {}
        self._app_cache: dict[str, Service | None] = {}
        for name, vendor, cat, risk, reason, origin, doms in _RAW:
            self._add(name, vendor, cat, risk, reason, origin, doms.split())
        for rx, name, tag in _HOST_PATTERNS:
            self.patterns.append((re.compile(rx), self.services[name], tag))
        for suffix, rx, name, tag in _PATH_SERVICES:
            self.path_services.setdefault(suffix, []).append((re.compile(rx, re.I), self.services[name], tag))
        self.app_aliases = sorted(((k, self.services[v]) for k, v in _APP_ALIASES.items()), key=lambda kv: -len(kv[0]))
        if extra_path:
            self.load_extra(extra_path)

    def _add(self, name, vendor, cat, risk, reason, origin, domains):
        svc = self.services.get(name)
        if svc is None:
            svc = self.services[name] = Service(name, vendor, cat, risk, reason, origin)
        else:
            svc.vendor, svc.category, svc.risk, svc.reason, svc.origin = vendor, cat, risk, reason, origin
        for d in domains:
            dom, _, tag = d.partition(":")
            dom = dom.lower().strip(".")
            svc.domains.append(dom)
            self.suffix[dom] = (svc, tag or None)
        return svc

    def load_extra(self, path):
        """JSON list of {name, vendor, category, risk, reason, origin, domains:[...]} to add/override."""
        with open(path, encoding="utf-8") as fh:
            for item in json.load(fh):
                base = self.services.get(item["name"])
                self._add(item["name"],
                          item.get("vendor", base.vendor if base else item["name"]),
                          item.get("category", base.category if base else "chat"),
                          item.get("risk", base.risk if base else "medium"),
                          item.get("reason", base.reason if base else "custom"),
                          item.get("origin", base.origin if base else "?"),
                          item.get("domains", []))
        self._host_cache.clear()

    # -- matching ---------------------------------------------------------------------
    def match_host(self, host: str):
        """Return (Service, tag) or None for a hostname."""
        hit = self._host_cache.get(host, 0)
        if hit != 0:
            return hit
        res = None
        h = host
        while True:
            res = self.suffix.get(h)
            if res or "." not in h:
                break
            h = h.split(".", 1)[1]
        if res is None:
            for rx, svc, tag in self.patterns:
                if rx.search(host):
                    res = (svc, tag)
                    break
        if len(self._host_cache) > 500_000:
            self._host_cache.clear()
        self._host_cache[host] = res
        return res

    def match_path(self, host: str, path: str):
        """Services that live under a shared (non-AI) host, e.g. bing.com/chat."""
        if not path:
            return None
        h = host
        while True:
            rules = self.path_services.get(h)
            if rules:
                for rx, svc, tag in rules:
                    if rx.search(path):
                        return svc, tag
            if "." not in h:
                return None
            h = h.split(".", 1)[1]

    def match_app(self, app: str):
        hit = self._app_cache.get(app, 0)
        if hit != 0:
            return hit
        norm = re.sub(r"[^a-z0-9]", "", app.lower())
        res = None
        if norm:
            for alias, svc in self.app_aliases:
                if norm == alias or (alias not in _EXACT_ONLY and alias in norm):
                    res = svc
                    break
        if len(self._app_cache) > 100_000:
            self._app_cache.clear()
        self._app_cache[app] = res
        return res

    def dynamic_service(self, host: str) -> Service:
        """A service the firewall itself categorised as AI but that is not in the catalog."""
        dom = registrable(host)
        name = f"{dom} (uncatalogued)"
        svc = self.services.get(name)
        if svc is None:
            svc = self.services[name] = Service(name, "?", "uncatalogued", "medium", "unknown", "?", [dom], dynamic=True)
        return svc
