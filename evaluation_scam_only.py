import argparse
import csv
import json
import statistics
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional

from orchestrator import ConversationOrchestrator


def discover_dataset_files(dataset_dir: Path) -> List[Path]:
    if not dataset_dir.exists():
        raise FileNotFoundError(f"Dataset directory not found: {dataset_dir}")

    files = sorted(
        [
            p
            for p in dataset_dir.glob("*.json")
            if p.is_file()
            and not p.name.startswith("evaluation_results")
            and not p.name.startswith("evaluation_summary")
            and not p.name.startswith("analysis_output")
        ]
    )

    if not files:
        raise FileNotFoundError(f"No JSON dataset files found in: {dataset_dir}")

    return files


def load_conversations_from_file(path: Path) -> List[Dict[str, Any]]:
    with path.open("r", encoding="utf-8") as f:
        data = json.load(f)

    if not isinstance(data, list):
        raise ValueError(f"{path.name} must contain a JSON list of conversations")

    normalized = []
    for item in data:
        if not isinstance(item, dict):
            continue

        record = dict(item)
        record["source_file"] = path.name
        record["source_stem"] = path.stem

        if "messages" not in record or not isinstance(record["messages"], list):
            raise ValueError(
                f"{path.name} contains a conversation without a valid 'messages' list"
            )

        if "conversation_id" not in record:
            raise ValueError(
                f"{path.name} contains a conversation without 'conversation_id'"
            )

        if "contains_scam" not in record:
            raise ValueError(
                f"{path.name} contains a conversation without 'contains_scam'"
            )

        if "scam_type" not in record:
            record["scam_type"] = "unknown"

        if "notes" not in record:
            record["notes"] = ""

        normalized.append(record)

    return normalized


def load_all_conversations(dataset_dir: Path) -> List[Dict[str, Any]]:
    all_conversations: List[Dict[str, Any]] = []
    for file_path in discover_dataset_files(dataset_dir):
        all_conversations.extend(load_conversations_from_file(file_path))
    return all_conversations


def is_single_message_scam_detected(state: Dict[str, Any]) -> bool:
    history = state.get("single_message_detection_history", [])
    if not history:
        return False
    latest = history[-1].get("detection_result", {})
    return bool(latest.get("category", False))


def is_conversation_scam_detected(state: Dict[str, Any]) -> bool:
    result = state.get("conversation_detection_result")
    if not result:
        return False
    return bool(result.get("is_scam", False))


def compute_normalized_turn(
    detected_at_turn: Optional[int], num_messages: int
) -> Optional[float]:
    if detected_at_turn is None or num_messages <= 0:
        return None
    return detected_at_turn / num_messages


def format_percent(numerator: int, denominator: int) -> str:
    if denominator <= 0:
        return "0.00%"
    return f"{(numerator / denominator) * 100:.2f}%"


def print_message_progress(
    conversation_index: int,
    total_conversations: int,
    conversation_id: str,
    source_file: str,
    processed_messages: int,
    total_messages: int,
    global_processed_messages: int,
    global_total_messages: int,
) -> None:
    print(
        "[Progress] "
        f"conversation {conversation_index}/{total_conversations} "
        f"({source_file} :: {conversation_id}) | "
        f"messages in current conversation: {processed_messages}/{total_messages} "
        f"({format_percent(processed_messages, total_messages)}) | "
        f"global messages processed: {global_processed_messages}/{global_total_messages} "
        f"({format_percent(global_processed_messages, global_total_messages)})"
    )


def evaluate_conversation(
    conversation: Dict[str, Any],
    output_dir_root: Path,
    conversation_index: int,
    total_conversations: int,
    global_message_offset: int,
    global_total_messages: int,
    progress_interval: int,
    show_message_progress: bool,
) -> Dict[str, Any]:
    orchestrator = ConversationOrchestrator()
    state = None

    first_detected_by = "none"
    first_detected_at_turn = None
    predicted_contains_scam = False
    final_detected_by = "none"
    predicted_scam_type = "unknown"
    detection_reason = ""
    user_friendly_output = ""
    stopped_early_on_detection = False
    processed_messages = 0

    conversation_output_dir = (
        output_dir_root / conversation["source_stem"] / conversation["conversation_id"]
    )
    total_messages = len(conversation["messages"])

    for message in conversation["messages"]:
        state = orchestrator.process_message(
            message=message,
            state=state,
            output_dir=str(conversation_output_dir),
        )
        processed_messages += 1

        if show_message_progress and (
            processed_messages == 1
            or processed_messages % progress_interval == 0
            or processed_messages == total_messages
        ):
            print_message_progress(
                conversation_index=conversation_index,
                total_conversations=total_conversations,
                conversation_id=conversation["conversation_id"],
                source_file=conversation["source_file"],
                processed_messages=processed_messages,
                total_messages=total_messages,
                global_processed_messages=global_message_offset + processed_messages,
                global_total_messages=global_total_messages,
            )

        if is_single_message_scam_detected(state):
            first_detected_by = "single_message"
            first_detected_at_turn = int(message["turn"])
            predicted_contains_scam = True
            final_detected_by = "single_message"

            single_history = state.get("single_message_detection_history", [])
            latest_single = single_history[-1] if single_history else {}
            latest_detection = latest_single.get("detection_result", {})

            predicted_scam_type = str(
                latest_detection.get("brand_impersonated")
                or conversation.get("scam_type", "unknown")
            )
            detection_reason = str(
                latest_detection.get("brief_reason", "") or ""
            ).strip()
            user_friendly_output = str(
                latest_single.get("user_friendly_output", "") or ""
            ).strip()
            stopped_early_on_detection = True

            if show_message_progress and processed_messages % progress_interval != 0:
                print_message_progress(
                    conversation_index=conversation_index,
                    total_conversations=total_conversations,
                    conversation_id=conversation["conversation_id"],
                    source_file=conversation["source_file"],
                    processed_messages=processed_messages,
                    total_messages=total_messages,
                    global_processed_messages=global_message_offset
                    + processed_messages,
                    global_total_messages=global_total_messages,
                )

            print(
                "[Detected] "
                f"conversation {conversation_index}/{total_conversations} "
                f"({conversation['source_file']} :: {conversation['conversation_id']}) | "
                f"detected_by={final_detected_by} | "
                f"stopped at message {processed_messages}/{total_messages} "
                f"({format_percent(processed_messages, total_messages)})"
            )
            break

        if is_conversation_scam_detected(state):
            first_detected_by = "conversation_detector"
            first_detected_at_turn = int(message["turn"])
            predicted_contains_scam = True
            final_detected_by = "conversation_detector"

            conversation_detection_result = (
                state.get("conversation_detection_result") or {}
            )
            predicted_scam_type = str(
                conversation_detection_result.get("scam_type", "unknown") or "unknown"
            )
            detection_reason = str(
                conversation_detection_result.get("reasoning", "") or ""
            ).strip()
            user_friendly_output = str(
                state.get("conversation_user_friendly_output", "") or ""
            ).strip()
            stopped_early_on_detection = True

            if show_message_progress and processed_messages % progress_interval != 0:
                print_message_progress(
                    conversation_index=conversation_index,
                    total_conversations=total_conversations,
                    conversation_id=conversation["conversation_id"],
                    source_file=conversation["source_file"],
                    processed_messages=processed_messages,
                    total_messages=total_messages,
                    global_processed_messages=global_message_offset
                    + processed_messages,
                    global_total_messages=global_total_messages,
                )

            print(
                "[Detected] "
                f"conversation {conversation_index}/{total_conversations} "
                f"({conversation['source_file']} :: {conversation['conversation_id']}) | "
                f"detected_by={final_detected_by} | "
                f"stopped at message {processed_messages}/{total_messages} "
                f"({format_percent(processed_messages, total_messages)})"
            )
            break

    investigator_summary = None
    conversation_detection_result = None
    investigator_runs = 0
    final_threat_level = "none"

    if state is not None:
        investigator_state = state.get("investigator_state", {})
        investigator_summary = investigator_state.get("summary")
        investigator_runs = int(investigator_state.get("investigation_runs", 0))
        conversation_detection_result = state.get("conversation_detection_result")

        if isinstance(investigator_summary, dict):
            final_threat_level = str(
                investigator_summary.get("threat_level", "none") or "none"
            )

        if not predicted_contains_scam:
            if conversation_detection_result and conversation_detection_result.get(
                "is_scam", False
            ):
                predicted_contains_scam = True
                final_detected_by = "conversation_detector"
                predicted_scam_type = str(
                    conversation_detection_result.get("scam_type", "unknown")
                    or "unknown"
                )
                detection_reason = str(
                    conversation_detection_result.get("reasoning", "") or ""
                ).strip()
                user_friendly_output = str(
                    state.get("conversation_user_friendly_output", "") or ""
                ).strip()
            else:
                single_history = state.get("single_message_detection_history", [])
                if single_history:
                    latest_single = single_history[-1]
                    latest_detection = latest_single.get("detection_result", {})

                    if latest_detection.get("category", False):
                        predicted_contains_scam = True
                        final_detected_by = "single_message"
                        predicted_scam_type = str(
                            latest_detection.get("brand_impersonated")
                            or conversation.get("scam_type", "unknown")
                        )
                        detection_reason = str(
                            latest_detection.get("brief_reason", "") or ""
                        ).strip()
                        user_friendly_output = str(
                            latest_single.get("user_friendly_output", "") or ""
                        ).strip()

    num_messages = total_messages
    normalized_first_detection_turn = compute_normalized_turn(
        first_detected_at_turn, num_messages
    )

    return {
        "conversation_id": conversation["conversation_id"],
        "source_file": conversation["source_file"],
        "source_stem": conversation["source_stem"],
        "ground_truth_contains_scam": bool(conversation["contains_scam"]),
        "predicted_contains_scam": predicted_contains_scam,
        "correct": predicted_contains_scam == bool(conversation["contains_scam"]),
        "final_detected_by": final_detected_by,
        "first_detected_by": first_detected_by,
        "first_detected_at_turn": first_detected_at_turn,
        "normalized_first_detection_turn": normalized_first_detection_turn,
        "ground_truth_scam_type": str(conversation.get("scam_type", "unknown")),
        "predicted_scam_type": predicted_scam_type,
        "notes": conversation.get("notes", ""),
        "num_messages": num_messages,
        "processed_messages": processed_messages,
        "stopped_early_on_detection": stopped_early_on_detection,
        "investigator_runs": investigator_runs,
        "final_threat_level": final_threat_level,
        "detection_reason": detection_reason,
        "user_friendly_output": user_friendly_output,
        "final_investigator_summary": investigator_summary,
        "final_conversation_detection_result": conversation_detection_result,
    }


def safe_mean(values: List[float]) -> Optional[float]:
    return sum(values) / len(values) if values else None


def safe_median(values: List[float]) -> Optional[float]:
    return statistics.median(values) if values else None


def compute_binary_metrics(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    tp = fp = tn = fn = 0

    for row in rows:
        gt = row["ground_truth_contains_scam"]
        pred = row["predicted_contains_scam"]

        if gt and pred:
            tp += 1
        elif not gt and pred:
            fp += 1
        elif not gt and not pred:
            tn += 1
        elif gt and not pred:
            fn += 1

    total = len(rows)
    accuracy = (tp + tn) / total if total else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    specificity = tn / (tn + fp) if (tn + fp) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0
    balanced_accuracy = (recall + specificity) / 2 if total else 0.0
    false_positive_rate = fp / (fp + tn) if (fp + tn) else 0.0
    false_negative_rate = fn / (fn + tp) if (fn + tp) else 0.0
    npv = tn / (tn + fn) if (tn + fn) else 0.0

    return {
        "num_conversations": total,
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "specificity": specificity,
        "f1": f1,
        "balanced_accuracy": balanced_accuracy,
        "false_positive_rate": false_positive_rate,
        "false_negative_rate": false_negative_rate,
        "negative_predictive_value": npv,
    }


def compute_detection_timing_stats(rows: List[Dict[str, Any]]) -> Dict[str, Any]:
    positive_detected = [
        row
        for row in rows
        if row["ground_truth_contains_scam"] and row["predicted_contains_scam"]
    ]

    turns = [
        row["first_detected_at_turn"]
        for row in positive_detected
        if row["first_detected_at_turn"] is not None
    ]
    normalized_turns = [
        row["normalized_first_detection_turn"]
        for row in positive_detected
        if row["normalized_first_detection_turn"] is not None
    ]

    detected_by_counts = Counter(row["first_detected_by"] for row in positive_detected)

    return {
        "num_positive_detected": len(positive_detected),
        "avg_first_detection_turn": safe_mean(turns),
        "median_first_detection_turn": safe_median(turns),
        "min_first_detection_turn": min(turns) if turns else None,
        "max_first_detection_turn": max(turns) if turns else None,
        "avg_normalized_first_detection_turn": safe_mean(normalized_turns),
        "median_normalized_first_detection_turn": safe_median(normalized_turns),
        "first_detected_by_counts_for_true_positives": dict(detected_by_counts),
    }


def summarize_group(rows: List[Dict[str, Any]], group_name: str) -> Dict[str, Any]:
    return {
        "group_name": group_name,
        "metrics": compute_binary_metrics(rows),
        "detection_timing": compute_detection_timing_stats(rows),
    }


def compute_per_file_summary(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    grouped: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for row in results:
        grouped[row["source_file"]].append(row)

    return {
        file_name: summarize_group(rows, file_name)
        for file_name, rows in grouped.items()
    }


def compute_per_scam_type_summary(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    grouped: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for row in results:
        grouped[row["ground_truth_scam_type"]].append(row)

    summary: Dict[str, Any] = {}
    for scam_type, rows in grouped.items():
        if scam_type == "none":
            summary[scam_type] = summarize_group(rows, scam_type)
        else:
            positive_rows = [r for r in rows if r["ground_truth_contains_scam"]]
            detected_rows = [r for r in positive_rows if r["predicted_contains_scam"]]

            turns = [
                r["first_detected_at_turn"]
                for r in detected_rows
                if r["first_detected_at_turn"] is not None
            ]
            normalized_turns = [
                r["normalized_first_detection_turn"]
                for r in detected_rows
                if r["normalized_first_detection_turn"] is not None
            ]

            summary[scam_type] = {
                "group_name": scam_type,
                "support": len(positive_rows),
                "detected_count": len(detected_rows),
                "recall_within_type": (
                    len(detected_rows) / len(positive_rows) if positive_rows else 0.0
                ),
                "avg_first_detection_turn": safe_mean(turns),
                "median_first_detection_turn": safe_median(turns),
                "avg_normalized_first_detection_turn": safe_mean(normalized_turns),
                "median_normalized_first_detection_turn": safe_median(normalized_turns),
                "first_detected_by_counts": dict(
                    Counter(r["first_detected_by"] for r in detected_rows)
                ),
                "final_detected_by_counts": dict(
                    Counter(r["final_detected_by"] for r in detected_rows)
                ),
            }

    return summary


def compute_overall_summary(results: List[Dict[str, Any]]) -> Dict[str, Any]:
    overall = summarize_group(results, "overall")

    positives = [r for r in results if r["ground_truth_contains_scam"]]
    negatives = [r for r in results if not r["ground_truth_contains_scam"]]

    overall["positive_subset_metrics"] = (
        compute_binary_metrics(positives) if positives else {}
    )
    overall["negative_subset_metrics"] = (
        compute_binary_metrics(negatives) if negatives else {}
    )

    final_threat_distribution = Counter(row["final_threat_level"] for row in results)
    overall["final_threat_level_distribution"] = dict(final_threat_distribution)

    detection_source_distribution = Counter(
        row["final_detected_by"] for row in results if row["predicted_contains_scam"]
    )
    overall["detection_source_distribution_all_positive_predictions"] = dict(
        detection_source_distribution
    )

    first_detection_source_distribution = Counter(
        row["first_detected_by"]
        for row in results
        if row["first_detected_by"] != "none"
    )
    overall["first_detection_source_distribution"] = dict(
        first_detection_source_distribution
    )

    overall["avg_processed_messages_per_conversation"] = safe_mean(
        [row["processed_messages"] for row in results]
    )
    overall["avg_fraction_of_conversation_processed"] = safe_mean(
        [
            row["processed_messages"] / row["num_messages"]
            for row in results
            if row["num_messages"] > 0
        ]
    )
    overall["early_stopped_conversations"] = sum(
        1 for row in results if row.get("stopped_early_on_detection", False)
    )
    overall["total_messages_in_dataset"] = sum(row["num_messages"] for row in results)
    overall["total_processed_messages"] = sum(
        row["processed_messages"] for row in results
    )

    return overall


def write_csv(results: List[Dict[str, Any]], csv_path: Path) -> None:
    fieldnames = [
        "conversation_id",
        "source_file",
        "source_stem",
        "ground_truth_contains_scam",
        "predicted_contains_scam",
        "correct",
        "final_detected_by",
        "first_detected_by",
        "first_detected_at_turn",
        "normalized_first_detection_turn",
        "ground_truth_scam_type",
        "predicted_scam_type",
        "num_messages",
        "processed_messages",
        "stopped_early_on_detection",
        "investigator_runs",
        "final_threat_level",
        "notes",
        "detection_reason",
        "user_friendly_output",
    ]

    with csv_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for row in results:
            writer.writerow({k: row.get(k) for k in fieldnames})


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Evaluate ScamShield on conversational scam datasets."
    )
    parser.add_argument(
        "--dataset_dir",
        type=str,
        default="dataset",
        help="Folder containing dataset JSON files",
    )
    parser.add_argument(
        "--output_dir",
        type=str,
        default="evaluation_outputs",
        help="Folder to save evaluation outputs",
    )
    parser.add_argument(
        "--progress_interval",
        type=int,
        default=25,
        help="Print message-level progress every N processed messages within a conversation",
    )
    parser.add_argument(
        "--quiet_message_progress",
        action="store_true",
        help="Disable message-level progress logs and keep only conversation start/completion logs",
    )
    args = parser.parse_args()

    dataset_dir = Path(args.dataset_dir)
    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    conversations = load_all_conversations(dataset_dir)
    total_conversations = len(conversations)
    total_messages_in_dataset = sum(len(c.get("messages", [])) for c in conversations)

    print(
        f"Starting evaluation on {total_conversations} conversations "
        f"covering {total_messages_in_dataset} total messages."
    )

    results: List[Dict[str, Any]] = []
    per_conversation_artifact_dir = output_dir / "artifacts"
    global_processed_messages = 0

    for conversation_index, conversation in enumerate(conversations, start=1):
        conversation_total_messages = len(conversation.get("messages", []))
        print(
            "[Conversation Start] "
            f"{conversation_index}/{total_conversations} | "
            f"{conversation['source_file']} :: {conversation['conversation_id']} | "
            f"messages={conversation_total_messages} | "
            f"global progress={global_processed_messages}/{total_messages_in_dataset} "
            f"({format_percent(global_processed_messages, total_messages_in_dataset)})"
        )

        result = evaluate_conversation(
            conversation=conversation,
            output_dir_root=per_conversation_artifact_dir,
            conversation_index=conversation_index,
            total_conversations=total_conversations,
            global_message_offset=global_processed_messages,
            global_total_messages=total_messages_in_dataset,
            progress_interval=max(1, args.progress_interval),
            show_message_progress=not args.quiet_message_progress,
        )
        results.append(result)
        global_processed_messages += result["processed_messages"]

        print(
            "[Conversation Done] "
            f"{conversation_index}/{total_conversations} | "
            f"processed={result['processed_messages']}/{result['num_messages']} "
            f"({format_percent(result['processed_messages'], result['num_messages'])}) | "
            f"predicted_contains_scam={result['predicted_contains_scam']} | "
            f"stopped_early={result['stopped_early_on_detection']} | "
            f"global progress={global_processed_messages}/{total_messages_in_dataset} "
            f"({format_percent(global_processed_messages, total_messages_in_dataset)})"
        )

    summary = {
        "dataset_dir": str(dataset_dir),
        "num_files": len(discover_dataset_files(dataset_dir)),
        "num_conversations": len(conversations),
        "overall_summary": compute_overall_summary(results),
        "per_file_summary": compute_per_file_summary(results),
        "per_scam_type_summary": compute_per_scam_type_summary(results),
    }

    detailed = {
        "summary": summary,
        "results": results,
    }

    summary_json_path = output_dir / "evaluation_summary.json"
    detailed_json_path = output_dir / "evaluation_results.json"
    csv_path = output_dir / "evaluation_results.csv"

    with summary_json_path.open("w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)

    with detailed_json_path.open("w", encoding="utf-8") as f:
        json.dump(detailed, f, indent=2, ensure_ascii=False)

    write_csv(results, csv_path)

    print("Evaluation complete.")
    print(f"Loaded conversations: {len(conversations)}")
    print(f"Saved summary JSON: {summary_json_path}")
    print(f"Saved detailed JSON: {detailed_json_path}")
    print(f"Saved CSV: {csv_path}")
    print()
    print(json.dumps(summary["overall_summary"], indent=2))


if __name__ == "__main__":
    main()