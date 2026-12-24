"""Regression tests for Issue 6: masked dictionary keys must be restored."""

from __future__ import annotations

import json

from vaultproxy.restore import _restore_nested_strings
from vaultproxy.server import restore_json_payload
from vaultproxy.vault import RequestVault


def test_restore_json_payload_restores_dict_keys_values_and_tool_arg_keys() -> None:
    vault = RequestVault()
    t_mob = vault.get_or_create_token("9876543210", "MOBILE")
    t_pan = vault.get_or_create_token("ABCPB1234F", "PAN")

    payload = {
        "choices": [
            {
                "message": {
                    "content": json.dumps({t_mob: t_pan}),
                    "metadata": {t_mob: f"owner={t_pan}"},
                    "tool_calls": [
                        {
                            "function": {
                                "name": "lookup",
                                "arguments": json.dumps({t_mob: t_pan}),
                            }
                        }
                    ],
                }
            }
        ]
    }
    restored = restore_json_payload(payload, vault)
    msg = restored["choices"][0]["message"]
    assert msg["metadata"] == {"9876543210": "owner=ABCPB1234F"}
    assert json.loads(msg["content"]) == {"9876543210": "ABCPB1234F"}
    assert json.loads(msg["tool_calls"][0]["function"]["arguments"]) == {
        "9876543210": "ABCPB1234F"
    }


def test_restore_nested_strings_restores_dict_keys_and_arguments() -> None:
    vault = RequestVault()
    t_mob = vault.get_or_create_token("9876543210", "MOBILE")
    t_val = vault.get_or_create_token('a"b\nc', "SECRET")

    obj = {
        "response": {
            "output": [
                {
                    "type": "function_call",
                    "arguments": json.dumps({t_mob: t_val}),
                    "meta": {t_mob: "ok"},
                }
            ]
        }
    }
    restored = _restore_nested_strings(obj, vault)
    item = restored["response"]["output"][0]
    assert item["meta"] == {"9876543210": "ok"}
    assert json.loads(item["arguments"]) == {"9876543210": 'a"b\nc'}
