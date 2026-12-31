#!/usr/bin/env python3

"""
Author: Rajib Dash
Description: Tests for signed web tokens, with the published examples of RFC 7515.
"""

import base64
import importlib.util
import json
from typing import Any
from unittest import TestCase, skipUnless

from security_hub.hub.network_functions import jws

# RFC 7515 appendix A.1 (HS256) and A.3 (ES256)
PAYLOAD = (
    "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFt"
    "cGxlLmNvbS9pc19yb290Ijp0cnVlfQ"
)
HS256 = f"eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.{PAYLOAD}.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
HS256_KEY = (
    "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow"
)
ES256 = (
    f"eyJhbGciOiJFUzI1NiJ9.{PAYLOAD}."
    "DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q"
)
ES256_X = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU"
ES256_Y = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"
KEY = jws.HmacKey(b"k" * 32, "one")
KEYS = {"one": KEY}


def text(value: object) -> str:
    """Return JSON in base64url."""
    return jws.encode(json.dumps(value).encode())


def signed(head: object, claims: object = None, key: jws.SignKey = KEY) -> str:
    """Return a correctly signed token with any header."""
    message = f"{text(head)}.{text({} if claims is None else claims)}"
    return f"{message}.{jws.encode(key.sign(message.encode()))}"


class JwsTests(TestCase):
    def refused(self, token: object, keys: Any = None) -> None:
        with self.assertRaises(jws.JwsError):
            jws.verify(token, KEYS if keys is None else keys)

    def test_the_published_hs256_example(self) -> None:
        key = jws.HmacKey(jws.decode(HS256_KEY), "rfc")
        jws.check(HS256, key)
        self.assertEqual(jws.read(HS256)[1]["iss"], "joe")
        with self.assertRaises(jws.JwsError):
            jws.check(HS256, KEY)

    def test_a_token_round_trip(self) -> None:
        token = jws.sign({"sub": "é"}, KEY, x5c=["a"])
        self.assertEqual(jws.verify(token, KEYS), {"sub": "é"})
        self.assertEqual(
            jws.read(token)[0], {"alg": "HS256", "typ": "JWT", "kid": "one", "x5c": ["a"]}
        )

    def test_the_key_decides_the_algorithm(self) -> None:
        good = {"alg": "HS256", "kid": "one"}
        self.assertEqual(jws.verify(signed(good), KEYS), {})
        for change in list[Any]([
            {"alg": "none"}, {"alg": "HS512"}, {"alg": "ES256"}, {"alg": None}, {"kid": "two"},
            {"kid": None}, {"kid": ["one"]}, {"jwk": {}}, {"crit": ["exp"]}, {"crit": []},
        ]):
            with self.subTest(change=change):
                self.refused(signed({**good, **change}))
        self.refused(f"{text({'alg': 'none', 'kid': 'one'})}.{text({})}.")

    def test_changed_and_malformed_tokens_are_refused(self) -> None:
        token = jws.sign({"sub": "a"}, KEY)
        head, claims, signature = token.split(".")
        # The last character holds unused bits, so another spelling must not pass
        last = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
        twin = signature[:-1] + last[last.index(signature[-1]) + 1]
        self.assertEqual(
            base64.urlsafe_b64decode(twin + "="), base64.urlsafe_b64decode(signature + "=")
        )
        for bad in list[Any]([
            f"{head}.{text({'sub': 'b'})}.{signature}", f"{head}.{claims}.{twin}",
            f"{head}.{claims}.", f"{head}.{claims}", f"{token}.", f"{token}=", f" {token}",
            f"{head}.{claims}.{signature}\n", None, 5, b"a.b.c", "", "..", "é.é.é",
            signed([]), signed({"alg": "HS256", "kid": "one"}, []),
            jws.sign({"sub": "a" * jws.MAXIMUM_LENGTH}, KEY),
        ]):
            with self.subTest(bad=str(bad)[-30:]):
                self.refused(bad)

    def test_a_repeated_name_is_refused(self) -> None:
        head = text({"alg": "HS256", "kid": "one"})
        claims = jws.encode(b'{"sub":"a","sub":"b"}')
        message = f"{head}.{claims}"
        self.refused(f"{message}.{jws.encode(KEY.sign(message.encode()))}")

    def test_a_short_shared_key_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            jws.HmacKey(b"k" * 31, "one")


@skipUnless(importlib.util.find_spec("cryptography"), "requires the clearance extra")
class Es256Tests(TestCase):
    def setUp(self) -> None:
        from security_hub.clearance.certificates import new_key

        self.private, self.public = new_key()
        self.key = jws.Es256Key(self.private, "one")

    def test_the_published_es256_example(self) -> None:
        from cryptography.hazmat.primitives.asymmetric import ec

        x, y = (int.from_bytes(jws.decode(value), "big") for value in (ES256_X, ES256_Y))
        key = jws.Es256PublicKey(
            ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key(), "rfc"
        )
        jws.check(ES256, key)
        with self.assertRaises(jws.JwsError):
            jws.check(ES256, self.key)

    def test_only_the_private_key_signs(self) -> None:
        token = jws.sign({"sub": "a"}, self.key)
        public = jws.Es256PublicKey.from_pem(self.public, "one")
        for key in (public, self.key.public):
            self.assertEqual(jws.verify(token, {"one": key}), {"sub": "a"})
            self.assertFalse(hasattr(key, "sign"))

    def test_a_public_key_is_never_used_as_a_shared_key(self) -> None:
        forged = signed(
            {"alg": "HS256", "kid": "one"}, {"sub": "a"}, jws.HmacKey(self.public, "one")
        )
        with self.assertRaises(jws.JwsError):
            jws.verify(forged, {"one": self.key.public})

    def test_wrong_signatures_are_refused(self) -> None:
        message = b"message"
        good = self.key.sign(message)
        self.assertTrue(self.key.check(message, good))
        order = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
        for bad in (
            b"", bytes(64), good[:-1], good + b"\0", good[32:] + good[:32], b"\xff" * 64,
            order.to_bytes(32, "big") * 2,
        ):
            self.assertFalse(self.key.check(message, bad))

    def test_other_curves_are_refused(self) -> None:
        from cryptography.hazmat.primitives.asymmetric import ec, ed25519

        for key in (ec.generate_private_key(ec.SECP384R1()), ed25519.Ed25519PrivateKey.generate()):
            with self.assertRaises(ValueError):
                jws.Es256PublicKey(key.public_key(), "one")

    @skipUnless(importlib.util.find_spec("jwt"), "requires PyJWT")
    def test_another_implementation_agrees(self) -> None:
        jwt = importlib.import_module("jwt")
        claims = {"sub": "a", "aud": "UDM"}
        ours = jws.sign(claims, self.key)
        self.assertEqual(
            jwt.decode(ours, self.public, algorithms=["ES256"], audience="UDM"), claims
        )
        theirs = jwt.encode(claims, self.private, algorithm="ES256", headers={"kid": "one"})
        self.assertEqual(jws.verify(theirs, {"one": self.key.public}), claims)
