"""Speak each line of script.txt into video/voice/NN.mp3 with a Microsoft neural voice (edge-tts).

    python video/voices.py PATH_TO_EDGE_TTS_LIBS

edge-tts sends the script text (only that) to Microsoft's speech service. Build-time only.
"""
import asyncio
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
VOICE = "en-US-AndrewNeural"


async def main(lib):
    sys.path.insert(0, lib)
    import edge_tts
    out = os.path.join(HERE, "voice")
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(HERE, "script.txt"), encoding="utf-8") as fh:
        lines = [ln.strip() for ln in fh if ln.strip()]
    for i, line in enumerate(lines):
        p = os.path.join(out, f"{i:02}.mp3")
        await edge_tts.Communicate(line, VOICE, rate="+4%").save(p)
        print(f"{p}  {os.path.getsize(p):,} bytes  {line[:60]}")


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1]))
