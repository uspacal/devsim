package mail_test

import (
	"testing"
	"time"

	"iamsim/internal/mail"
)

func TestMailServiceOutboundInboundAndPlusAddressing(t *testing.T) {
	svc := mail.NewService()

	// Default 4 mailboxes seeded.
	mbs := svc.ListMailboxes()
	if len(mbs) != 4 {
		t.Fatalf("expected 4 pre-seeded mailboxes, got %d", len(mbs))
	}
	if got := mail.BaseAddress("Support+RT-2FN-K9X.abc123@td.de"); got != "support@td.de" {
		t.Fatalf("unexpected BaseAddress: %q", got)
	}

	// Outbound email from Relay to Alice lands in Alice's inbox (unread) and Support's sent (read).
	outResp, err := svc.AcceptOutbound(mail.OutboundRequest{
		From:       mail.Address{Name: "Relay Support", Address: "support@td.de"},
		ReplyTo:    "support+RT-2FN-K9X.abc123@td.de",
		To:         []mail.Address{{Name: "Alice Meyer", Address: "alice@example.com"}},
		Subject:    "RT-2FN-K9X -- VPN disconnects randomly",
		MessageID:  "<msg-1@relay.local>",
		TextBody:   "Plain text fallback",
		HTMLBody:   "<p>Hello Alice</p>",
		Headers:    map[string]string{"X-Relay": "1"},
	})
	if err != nil {
		t.Fatalf("AcceptOutbound: %v", err)
	}
	if outResp.ProviderMessageID == "" {
		t.Fatalf("expected provider_message_id")
	}

	aliceInbox := svc.ListMessages("alice@example.com", "inbox")
	if len(aliceInbox) != 1 || aliceInbox[0].Read {
		t.Fatalf("expected 1 unread message in Alice inbox, got %+v", aliceInbox)
	}
	supportSent := svc.ListMessages("support@td.de", "sent")
	if len(supportSent) != 1 || !supportSent[0].Read {
		t.Fatalf("expected 1 read message in Support sent, got %+v", supportSent)
	}

	// Mark read updates unread count.
	if err := svc.MarkRead(aliceInbox[0].ID); err != nil {
		t.Fatalf("MarkRead: %v", err)
	}
	for _, mb := range svc.ListMailboxes() {
		if mb.Address == "alice@example.com" && mb.UnreadCount != 0 {
			t.Fatalf("expected 0 unread for alice, got %d", mb.UnreadCount)
		}
	}

	// Inbound reply to plus-addressed support address routes into Alice Sent AND Support Inbox.
	svc.RecordInbound(mail.InboundPayload{
		MessageID:  "<sim-reply-1@example.com>",
		InReplyTo:  "<msg-1@relay.local>",
		References: []string{"<msg-1@relay.local>"},
		From:       mail.Address{Name: "Alice Meyer", Address: "alice@example.com"},
		To:         []mail.Address{{Name: "Relay Support", Address: "support+RT-2FN-K9X.abc123@td.de"}},
		Subject:    "Re: RT-2FN-K9X -- VPN disconnects randomly",
		TextBody:   "Still happening on Wi-Fi!",
		ReceivedAt: time.Now().UTC(),
	}, mail.DeliveryStatus{TargetURL: "http://localhost:8081/api/v1/inbound/email", StatusCode: 200, OK: true})

	if got := len(svc.ListMessages("alice@example.com", "sent")); got != 1 {
		t.Fatalf("expected 1 sent message for alice, got %d", got)
	}
	supportInbox := svc.ListMessages("support@td.de", "inbox")
	if len(supportInbox) != 1 || supportInbox[0].To[0].Address != "support+RT-2FN-K9X.abc123@td.de" {
		t.Fatalf("expected plus-addressed inbound message in support inbox, got %+v", supportInbox)
	}

	// Add & delete custom mailbox.
	if _, err := svc.AddMailbox("charlie@example.com", "Charlie", "customer"); err != nil {
		t.Fatalf("AddMailbox: %v", err)
	}
	if err := svc.DeleteMailbox("charlie@example.com"); err != nil {
		t.Fatalf("DeleteMailbox: %v", err)
	}
}
