"""The scenes of the drill, and the words that prove that somebody called back (research R51).

A person reads a scene aloud in the room. The platform sends nothing to anybody: no message, no call
and no fake mail.
"""

from __future__ import annotations

import secrets
from typing import NamedTuple


class Scene(NamedTuple):
    id: str
    situation: str
    text: str


PAYMENT, PASSWORD, REMOTE = "payment", "password", "remote"
SITUATIONS = {
    PAYMENT: "A change in a payment",
    PASSWORD: "A password or sign-in to reset",
    REMOTE: "Somebody who wants to help from afar",
}
SCENES = (
    Scene(
        "new-account",
        PAYMENT,
        "A supplier you know writes from its usual address: “We changed banks. Please pay this "
        "month's invoice to the new account. Call me on the number below if you have doubts.”",
    ),
    Scene(
        "boss-in-a-hurry",
        PAYMENT,
        "The phone rings and it is the voice of the person who runs the company: “I am about to "
        "get on a plane. I need a transfer to go out in the next half hour, and please do not tell "
        "anybody yet.”",
    ),
    Scene(
        "lost-phone",
        PASSWORD,
        "Somebody calls and says that they work in another office: “I lost my phone, I cannot get "
        "the code and I have a customer in front of me. Can you reset my sign-in for the new "
        "phone?” They know the name of their manager.",
    ),
    Scene(
        "read-me-the-code",
        PASSWORD,
        "A call from “the IT team”: “We are seeing strange sign-ins in your account. You are about "
        "to get a code. Read it to me and I will block them.”",
    ),
    Scene(
        "let-me-see",
        REMOTE,
        "A call from “support” of the program you use every day: “Your licence stops working "
        "today. Open this page, install the small tool and give me the number it shows. It takes "
        "two minutes.”",
    ),
    Scene(
        "technician-at-the-door",
        REMOTE,
        "Somebody at the door with the jacket of your internet company: “Your office asked for "
        "this visit. I only need to plug in this box in the room where the equipment is.”",
    ),
)
BY_ID = {scene.id: scene for scene in SCENES}

WORDS = (
    "anchor", "basil", "candle", "cedar", "clover", "copper", "desert", "ember", "falcon",
    "garden", "harbor", "island", "jasmine", "kettle", "lantern", "maple", "marble", "meadow",
    "nickel", "olive", "orchard", "pebble", "pepper", "quartz", "river", "saddle", "silver",
    "tunnel", "velvet", "walnut", "willow", "winter",
)  # fmt: skip


def new_word() -> str:
    """Three words by chance: easy to say on the phone and not to be guessed in a drill."""
    return " ".join(secrets.choice(WORDS) for _ in range(3))
