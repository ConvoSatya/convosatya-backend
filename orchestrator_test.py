from pprint import pprint

from orchestrator import ConversationOrchestrator


messages = [
    {
        "turn": 1,
        "speaker": "Other Person",
        "text": "System Alert: Internal Notification #9928-B. This is a follow-up regarding the mandatory API version migration for all active workspace environments.",
    },
    {
        "turn": 2,
        "speaker": "User",
        "text": "Is this regarding the v2 to v3 deprecation? I thought that was scheduled for next month.",
    },
    {
        "turn": 3,
        "speaker": "Other Person",
        "text": "The timeline was moved up due to a critical handshake vulnerability in the legacy v2 libraries. We're currently assisting leads with the manual token re-validation.",
    },
    {
        "turn": 4,
        "speaker": "User",
        "text": "I'm in the middle of something. Can this wait until the afternoon?",
    },
    {
        "turn": 5,
        "speaker": "Other Person",
        "text": "If the token isn't refreshed by 14:00, your local environment will lose write-access to the central repository, which might lead to data desync.",
    },
    {
        "turn": 6,
        "speaker": "User",
        "text": "Fine. What do I need to do?",
    },
    {
        "turn": 7,
        "speaker": "Other Person",
        "text": "It’s a simple 'Environment Signature' check. I’m pushing a diagnostic packet to your device. You just need to authorize the 'Remote Debugging' bridge briefly.",
    },
    {
        "turn": 8,
        "speaker": "Other Person",
        "text": "If your mobile security suppresses the prompt, navigate to 'System > Developer Options' and enable 'Wireless Debugging' so the server can verify your machine ID.",
    },
    {
        "turn": 9,
        "speaker": "Other Person",
        "text": "Once enabled, input this 6-digit pairing code: 882-104. Then click this link to confirm the handshake: hxxps://internal-auth.dev-ops.support/verify/session_v3",
    },
    {
        "turn": 10,
        "speaker": "Other Person",
        "text": "I'll monitor the logs on this end. As soon as the 'Active' flag turns green, you can disable the debugging bridge and resume your work.",
    },
]


def print_turn_summary(state):
    last_event = state["artifact_events"][-1]
    turn = last_event["turn"]
    speaker = last_event["speaker"]

    print("\n" + "=" * 80)
    print(f"TURN {turn} | {speaker}")
    print("-" * 80)

    print("Artifact Trigger:")
    pprint(last_event["trigger_result"], sort_dicts=False)

    if last_event["extraction_result"] is not None:
        print("\nExtraction Result:")
        pprint(last_event["extraction_result"], sort_dicts=False)

    print("\nNew Artifacts:")
    pprint(last_event["new_artifacts"], sort_dicts=False)

    if last_event["verification_result"] is not None:
        print("\nVerification Result:")
        pprint(last_event["verification_result"], sort_dicts=False)

    if last_event["single_message_detection_result"] is not None:
        print("\nSingle Message Detection Result:")
        pprint(last_event["single_message_detection_result"], sort_dicts=False)

    if last_event["user_friendly_output"] is not None:
        print("\nUser Friendly Output:")
        print(last_event["user_friendly_output"])

    print("\nInvestigator State:")
    pprint(state["investigator_state"], sort_dicts=False)

    print("\nConversation Detection Result:")
    pprint(state["conversation_detection_result"], sort_dicts=False)

    print("\nVerified Artifacts So Far:")
    verified_snapshot = {
        "urls": sorted(list(state["verified_artifacts"]["urls"])),
        "phone_numbers": sorted(list(state["verified_artifacts"]["phone_numbers"])),
        "emails": sorted(list(state["verified_artifacts"]["emails"])),
    }
    pprint(verified_snapshot, sort_dicts=False)

    print(f"\nVerification History Count: {len(state['verification_history'])}")
    print(
        f"Single Message Detection History Count: "
        f"{len(state['single_message_detection_history'])}"
    )
    print(
        f"Conversation Detection History Count: "
        f"{len(state['conversation_detection_history'])}"
    )


def main():
    orchestrator = ConversationOrchestrator()
    state = None

    for message in messages:
        state = orchestrator.process_message(
            message=message,
            state=state,
            output_dir="orchestrator_output",
        )
        print_turn_summary(state)

    print("\n" + "=" * 80)
    print("FINAL STATE SUMMARY")
    print("=" * 80)

    print(f"Total Messages: {len(state['messages'])}")
    print(f"Artifact Events: {len(state['artifact_events'])}")
    print(f"Verification History Count: {len(state['verification_history'])}")
    print(
        f"Single Message Detection History Count: "
        f"{len(state['single_message_detection_history'])}"
    )
    print(
        f"Conversation Detection History Count: "
        f"{len(state['conversation_detection_history'])}"
    )

    print("\nFinal Investigator Summary:")
    pprint(state["investigator_state"]["summary"], sort_dicts=False)

    print("\nFinal Conversation Detection Result:")
    pprint(state["conversation_detection_result"], sort_dicts=False)

    print("\nFinal Verified Artifacts:")
    verified_snapshot = {
        "urls": sorted(list(state["verified_artifacts"]["urls"])),
        "phone_numbers": sorted(list(state["verified_artifacts"]["phone_numbers"])),
        "emails": sorted(list(state["verified_artifacts"]["emails"])),
    }
    pprint(verified_snapshot, sort_dicts=False)

    print("\nSingle Message Detection History:")
    pprint(state["single_message_detection_history"], sort_dicts=False)

    print("\nConversation Detection History:")
    pprint(state["conversation_detection_history"], sort_dicts=False)


if __name__ == "__main__":
    main()
