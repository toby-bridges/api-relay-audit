"""A loopback-only, non-streaming Anthropic Messages fixture."""

import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from itertools import count


MODEL = "claude-fixture"
REPLY = "magpie-fixture-ok"
PROMPT = "Reply with the single word: ok"


def user_message(messages):
    """Compare the probe in memory. Record the representation and match, never the text."""
    if not isinstance(messages, list) or len(messages) != 1:
        return "unexpected", False
    message = messages[0]
    if not isinstance(message, dict) or set(message) != {"role", "content"} or message["role"] != "user":
        return "unexpected", False
    content = message["content"]
    if isinstance(content, str):
        return "string", content == PROMPT
    if not isinstance(content, list) or len(content) != 1:
        return "unexpected", False
    block = content[0]
    if not isinstance(block, dict) or block.get("type") != "text":
        return "unexpected", False
    if set(block) == {"type", "text"}:
        return "text_block", block["text"] == PROMPT
    if set(block) == {"type", "text", "cache_control"}:
        return "text_block_with_cache_control", block["text"] == PROMPT
    return "unexpected", False


class Handler(BaseHTTPRequestHandler):
    def send_json(self, status, data):
        body = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        # Only the structured POST receipts below go to stdout.
        pass

    def do_GET(self):
        if self.path == "/v1/models":
            self.send_json(200, {"data": [{"id": MODEL, "type": "model"}]})
            return
        self.send_json(404, {"error": {"message": "unknown fixture endpoint"}})

    def do_POST(self):
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 65536:
                raise ValueError
            data = json.loads(self.rfile.read(size))
            if not isinstance(data, dict):
                raise ValueError
        except ValueError:
            data = {}
            status, response = 400, {"error": {"message": "invalid fixture request"}}
        else:
            status, response = self.reply(data)

        shape, exact = user_message(data.get("messages"))
        known_paths = ("/v1/messages", "/v1/chat/completions")
        receipt = {
            "request_no": next(self.server.request_numbers),
            "upstream_port": self.server.server_port,
            "method": "POST",
            "endpoint": self.path if self.path in known_paths else "other",
            "model": MODEL if data.get("model") == MODEL else "other",
            "user_content": shape,
            "exact_text": exact,
            "no_added_instructions": not data.get("system") and not data.get("instructions"),
            "stream_requested": bool(data.get("stream")),
            "status": status,
        }
        print(json.dumps(receipt), flush=True)
        self.send_json(status, response)

    def reply(self, data):
        if self.path != "/v1/messages" or data.get("model") != MODEL:
            return 404, {"error": {"message": "unsupported endpoint or model"}}
        if data.get("stream"):
            return 400, {"error": {"message": "fixture requires non-streaming mode"}}
        return 200, {
            "id": "msg_fixture",
            "type": "message",
            "role": "assistant",
            "model": MODEL,
            "content": [{"type": "text", "text": REPLY}],
            "stop_reason": "end_turn",
            "stop_sequence": None,
            "usage": {"input_tokens": 8, "output_tokens": 3},
        }


if __name__ == "__main__":
    with HTTPServer(("127.0.0.1", 0), Handler) as server:
        server.request_numbers = count(1)
        print(f"http://127.0.0.1:{server.server_port}", flush=True)
        server.serve_forever()
