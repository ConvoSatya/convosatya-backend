from investigator import ConversationInvestigator

messages = [
    {
        "turn": 1,
        "speaker": "Other Person",
        "text": "Hi, is this the driver from the airport? I’m waiting at Gate 4.",
    },
    {
        "turn": 2,
        "speaker": "User",
        "text": "Sorry, wrong number. I'm not a driver.",
    },
    {
        "turn": 3,
        "speaker": "Other Person",
        "text": "Oh, how embarrassing! I must have saved the contact incorrectly. You seem very polite—I’m Anna. Since we’ve met by chance, do you have WhatsApp?",
    },
    {"turn": 4, "speaker": "User", "text": "That's not necessary, but thanks."},
    {
        "turn": 5,
        "speaker": "Other Person",
        "text": "I insist! I actually just made $1,200 on a quick ETH trade while waiting for my flight. If you have a crypto wallet, I can show you how to make your first trade?",
    },
    {
        "turn": 6,
        "speaker": "User",
        "text": "I've never done crypto. Is it easy?",
    },
    {
        "turn": 7,
        "speaker": "Other Person",
        "text": "Very! Just download this app cryptowypto.com and deposit $200. I will guide you through the 'Gold Signal' right now. You'll double it in ten minutes.",
    },
    {
        "turn": 8,
        "speaker": "User",
        "text": "Okay, I just deposited the $200. What now?",
    },
    {
        "turn": 9,
        "speaker": "Other Person",
        "text": "Great. Now the money is 'locked' in the trade. To unlock the $400 profit, the system requires a one-time verification deposit of $500. Do it quickly!",
    },
    {
        "turn": 10,
        "speaker": "User",
        "text": "I just sent the $500. When can I withdraw everything?",
    },
    {
        "turn": 11,
        "speaker": "Other Person",
        "text": "Verification successful. But the market moved fast—you now have $1,500! Just pay the $300 transaction tax to my wallet address and the funds release instantly.",
    },
]

investigator = ConversationInvestigator(default_chunk_size=5)

state = None

while True:
    previous_count = 0 if state is None else state["last_investigated_count"]
    state = investigator.investigate(messages, state)

    if state["last_investigated_count"] == previous_count:
        break

print(f"{state}")
