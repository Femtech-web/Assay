"""Paid asks on Telegraph's escrow rail: a pre-funded balance in the Diamond, authorized per call by an EIP-191 message.

Every check runs before anything is signed: the offer must name the pinned Diamond, network and resource; its template
must hold each placeholder exactly once; its amount must fit the per-call and per-session caps. A delivered answer must
carry a receipt naming our signer and the signed amount. Nothing is retried: a second attempt is a second purchase.
"""
from __future__ import annotations

import base64
import json
import re
import time
import uuid
from dataclasses import dataclass

import httpx
from eth_account import Account
from eth_account.messages import encode_defunct

NODE = "https://devnode.telegraphprotocol.com"
NETWORK = "eip155:11155111"
DIAMOND = "0x72a70e949362670bf8bcead24efc5b8f950aa08b"
PLACEHOLDERS = ("{from}", "{nonce}", "{validAfter}", "{validBefore}")


class PolicyError(RuntimeError):
    pass


@dataclass
class Delivery:
    body: dict
    receipt: dict
    amount_uusdc: int


class EscrowClient:
    def __init__(self, private_key: str, max_call_uusdc: int, max_total_uusdc: int, node: str = NODE):
        self.account = Account.from_key(private_key)
        self.max_call, self.max_total, self.node = max_call_uusdc, max_total_uusdc, node
        self.committed = 0
        self.http = httpx.Client(timeout=httpx.Timeout(30, read=120), follow_redirects=False)

    def _offer(self, challenge: dict, resource: str) -> tuple[str, int]:
        for o in challenge.get("accepts", [])[:20]:
            extra = o.get("extra") or {}
            template = extra.get("message") or ""
            if (o.get("scheme") != "escrow" or o.get("network") != NETWORK or str(o.get("payTo", "")).lower() != DIAMOND
                    or extra.get("resource") != resource):
                continue
            if (f"pay to: {DIAMOND}" not in template.lower() or f"Network: {NETWORK}" not in template
                    or f"Resource: {resource}\n" not in template or any(template.count(p) != 1 for p in PLACEHOLDERS)):
                continue
            amount = re.search(r"^Amount:\s*(\d+)\s*uUSDC$", template, re.MULTILINE)
            if not amount or int(amount.group(1)) <= 0:
                continue
            if int(amount.group(1)) > self.max_call:
                raise PolicyError(f"quote {amount.group(1)} uUSDC exceeds the per-call cap")
            return template, int(amount.group(1))
        raise PolicyError("no escrow offer matches the pinned Diamond, network and resource")

    def ask(self, intent: str, params: dict, miner_id: str | None = None) -> Delivery | str:
        """A Delivery, or the reason there was none (a refusal or failure without a receipt is not charged)."""
        path = f"/engine/v1/ask/{miner_id}" if miner_id else "/engine/v1/ask"
        resource = path.removeprefix("/engine")
        body = {"intent": intent, "params": params}
        quote = self.http.post(self.node + path, json=body)
        if quote.status_code != 402:
            return f"expected a 402 challenge, got HTTP {quote.status_code}"
        template, amount = self._offer(quote.json(), resource)
        if self.committed + amount > self.max_total:
            raise PolicyError("this call would exceed the session cap")
        now, nonce = int(time.time()), str(uuid.uuid4())
        frm = self.account.address.lower()
        auth = {"from": frm, "to": DIAMOND, "value": str(amount), "validAfter": str(now - 5), "validBefore": str(now + 100),
                "nonce": nonce}
        message = (template.replace("{from}", frm).replace("{nonce}", nonce)
                   .replace("{validAfter}", auth["validAfter"]).replace("{validBefore}", auth["validBefore"]))
        signature = self.account.sign_message(encode_defunct(text=message)).signature.hex()
        header = base64.b64encode(json.dumps({"x402Version": 2, "scheme": "escrow", "network": NETWORK,
                                              "payload": {"signature": "0x" + signature.removeprefix("0x"),
                                                          "authorization": auth}}).encode()).decode()
        # Counted before sending: an interrupted call must never look cheaper than it might have been.
        self.committed += amount
        response = self.http.post(self.node + path, json=body, headers={"x-payment": header})
        receipt_header = response.headers.get("x-payment-response")
        if response.status_code != 200:
            if not receipt_header:
                self.committed -= amount
            return f"HTTP {response.status_code}: {response.text[:200]}"
        receipt = json.loads(base64.b64decode(receipt_header)) if receipt_header else {}
        if str(receipt.get("payer", "")).lower() != frm or receipt.get("amount_uusdc") != str(amount):
            raise PolicyError("receipt payer or amount differs from the signed authorization")
        return Delivery(body=response.json(), receipt=receipt, amount_uusdc=amount)
