"""Render persisted PSL observations for the local exercise interface."""

from html import escape


LABELS = {
    "email.submitted": "模拟邮件已提交",
    "smtp.accepted": "邮件服务器已接收",
    "smtp.rejected": "邮件服务器已拒绝",
    "link.accessed": "演练链接被访问",
    "recipient.reported": "参与者举报",
}
CLASSIFICATIONS = {
    "unknown": "访问者类型待确认",
    "human_confirmed": "已明确确认人工交互",
    "scanner": "自动扫描访问",
}


def render_tracking(events: list[dict]) -> str:
    observations = [event for event in events if event.get("message")]
    if not observations:
        return '<section aria-label="邮件追踪"><h2>邮件追踪</h2><p>启动活动后，将在这里显示邮件事件。</p></section>'
    groups = {}
    for event in observations:
        key = (event["message"]["message_id"], event.get("recipient", {}).get("recipient_id", "未知"))
        groups.setdefault(key, []).append(event)
    cards = []
    for (message_id, recipient), records in groups.items():
        rows = []
        for record in sorted(records, key=lambda item: (item["occurred_at"], item["event_id"])):
            event_type = record["event_type"]
            classification = record.get("interaction", {}).get("access_classification")
            detail = CLASSIFICATIONS.get(classification, classification or "")
            source = record.get("source", {}).get("source_id", "未知来源")
            rows.append(
                "<li>"
                f'<strong>{escape(LABELS.get(event_type, event_type))}</strong>'
                f'<p><time>{escape(record["occurred_at"])}</time> {escape(detail)}</p>'
                f'<details><summary>查看事件来源</summary><p>来源 {escape(source)}</p>'
                f'<p>事件标识 {escape(record["event_id"])}</p></details></li>'
            )
        cards.append(
            f'<article><h3>收件主体 {escape(recipient)}</h3>'
            f'<p>邮件标识 {escape(message_id)}</p>'
            f'<ol class="mail-timeline">{"".join(rows)}</ol></article>'
        )
    return '<section aria-label="邮件追踪"><h2>邮件追踪</h2><p>按单封邮件查看已记录的事件。时间显示来源记录中的时区。</p>' + "".join(cards) + "</section>"
