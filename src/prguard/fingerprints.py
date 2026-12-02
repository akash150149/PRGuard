"""Stable finding fingerprints that do not depend on line numbers."""
import hashlib
import re


def normalize_snippet(snippet: str) -> str:
    """Remove comments and whitespace outside quoted strings for stable identity."""
    result: list[str] = []
    index = 0
    quote: str | None = None
    while index < len(snippet):
        char = snippet[index]
        if quote is not None:
            result.append(char)
            if char == "\\" and index + 1 < len(snippet):
                index += 1
                result.append(snippet[index])
            elif char == quote:
                quote = None
            index += 1
            continue
        if char in ("'", '"', "`"):
            quote = char
            result.append(char)
            index += 1
        elif snippet.startswith("//", index):
            newline = snippet.find("\n", index)
            index = len(snippet) if newline < 0 else newline + 1
        elif snippet.startswith("/*", index):
            end = snippet.find("*/", index + 2)
            index = len(snippet) if end < 0 else end + 2
        elif char == "#" and (index == 0 or snippet[index - 1].isspace()):
            newline = snippet.find("\n", index)
            index = len(snippet) if newline < 0 else newline + 1
        elif char.isspace():
            index += 1
        else:
            result.append(char)
            index += 1
    return "".join(result)


def sast_fingerprint(rule_id: str, file: str, snippet: str) -> str:
    """Hash rule, stable path and normalized code; line numbers are intentionally absent."""
    normalized_path = file.replace("\\", "/")
    while normalized_path.startswith("./"):
        normalized_path = normalized_path[2:]
    material = "\0".join((rule_id, normalized_path, normalize_snippet(snippet)))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def fuzz_fingerprint(crash_type: str, stack_frames: list[str], top_n: int = 5) -> str:
    """Hash a crash class and its first normalized stack frames."""
    if top_n < 1:
        raise ValueError("top_n must be at least 1")
    normalized = [re.sub(r"\s+", " ", frame.strip()) for frame in stack_frames[:top_n]]
    material = "\0".join((crash_type.strip(), *normalized))
    return hashlib.sha256(material.encode("utf-8")).hexdigest()
