package mail

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"maps"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	ErrNotFound     = errors.New("not found")
	ErrInvalidInput = errors.New("invalid input")
	ErrConflict     = errors.New("already exists")
)

// Address represents a display name and email address pair.
type Address struct {
	Name    string `json:"name,omitempty"`
	Address string `json:"address"`
}

// Mailbox represents a simulated customer or support email account.
type Mailbox struct {
	Address   string    `json:"address"`
	Name      string    `json:"name"`
	Kind      string    `json:"kind"` // "customer" | "support"
	CreatedAt time.Time `json:"created_at"`
}

// MailboxSummary augments a Mailbox with live folder & unread counters for the UI.
type MailboxSummary struct {
	Mailbox
	UnreadCount int `json:"unread_count"`
	InboxCount  int `json:"inbox_count"`
	SentCount   int `json:"sent_count"`
}

// DeliveryStatus captures the HTTP result of delivering an inbound email to Relay.
type DeliveryStatus struct {
	TargetURL    string    `json:"target_url"`
	StatusCode   int       `json:"status_code,omitempty"`
	OK           bool      `json:"ok"`
	ResponseBody string    `json:"response_body,omitempty"`
	Error        string    `json:"error,omitempty"`
	DeliveredAt  time.Time `json:"delivered_at"`
}

// Message is a single email stored in a mailbox folder ("inbox" or "sent").
type Message struct {
	ID                string            `json:"id"`
	ProviderMessageID string            `json:"provider_message_id,omitempty"`
	Mailbox           string            `json:"mailbox"`
	Folder            string            `json:"folder"` // "inbox" | "sent"
	Read              bool              `json:"read"`
	Direction         string            `json:"direction"` // "outbound" (Relay->Sim) | "inbound" (Sim->Relay)
	From              Address           `json:"from"`
	ReplyTo           string            `json:"reply_to,omitempty"`
	To                []Address         `json:"to"`
	Cc                []Address         `json:"cc"`
	Subject           string            `json:"subject"`
	MessageID         string            `json:"message_id"`
	InReplyTo         string            `json:"in_reply_to,omitempty"`
	References        []string          `json:"references"`
	TextBody          string            `json:"text_body"`
	HTMLBody          string            `json:"html_body,omitempty"`
	Headers           map[string]string `json:"headers"`
	Delivery          *DeliveryStatus   `json:"delivery,omitempty"`
	CreatedAt         time.Time         `json:"created_at"`
}

// OutboundRequest is the Relay -> Sim payload for POST /api/v1/mail/send.
type OutboundRequest struct {
	From       Address           `json:"from"`
	ReplyTo    string            `json:"reply_to,omitempty"`
	To         []Address         `json:"to"`
	Cc         []Address         `json:"cc,omitempty"`
	Subject    string            `json:"subject"`
	MessageID  string            `json:"message_id,omitempty"`
	InReplyTo  string            `json:"in_reply_to,omitempty"`
	References []string          `json:"references,omitempty"`
	TextBody   string            `json:"text_body"`
	HTMLBody   string            `json:"html_body,omitempty"`
	Headers    map[string]string `json:"headers,omitempty"`
}

// OutboundResponse is returned with 202 Accepted by POST /api/v1/mail/send.
type OutboundResponse struct {
	ProviderMessageID string    `json:"provider_message_id"`
	AcceptedAt        time.Time `json:"accepted_at"`
}

// InboundPayload is the Sim -> Relay JSON webhook payload for POST /api/v1/inbound/email.
type InboundPayload struct {
	MessageID  string            `json:"message_id"`
	InReplyTo  string            `json:"in_reply_to,omitempty"`
	References []string          `json:"references"`
	From       Address           `json:"from"`
	To         []Address         `json:"to"`
	Cc         []Address         `json:"cc"`
	Subject    string            `json:"subject"`
	TextBody   string            `json:"text_body"`
	HTMLBody   string            `json:"html_body"`
	Headers    map[string]string `json:"headers"`
	ReceivedAt time.Time         `json:"received_at"`
}

// PortalTicketRecord tracks tickets submitted from the Customer Portal Simulator UI.
type PortalTicketRecord struct {
	ID            string    `json:"id"`
	HRUID         string    `json:"hruid,omitempty"`
	Title         string    `json:"title"`
	Description   string    `json:"description"`
	Priority      string    `json:"priority"`
	QueueSlug     string    `json:"queue_slug"`
	CustomerName  string    `json:"customer_name"`
	CustomerEmail string    `json:"customer_email"`
	Tags          []string  `json:"tags"`
	StatusCode    int       `json:"status_code,omitempty"`
	OK            bool      `json:"ok"`
	Error         string    `json:"error,omitempty"`
	ResponseBody  string    `json:"response_body,omitempty"`
	CreatedAt     time.Time `json:"created_at"`
}

// Service manages simulated mailboxes, email messages, and portal submission history in memory.
type Service struct {
	mu            sync.RWMutex
	mailboxes     map[string]Mailbox
	messages      []Message
	portalTickets []PortalTicketRecord
}

// NewService creates a Mail Simulator pre-seeded with default support and customer mailboxes.
func NewService() *Service {
	s := &Service{}
	s.Reset()
	return s
}

// Reset restores default pre-seeded mailboxes and clears ephemeral messages and portal history.
func (s *Service) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC()
	s.mailboxes = map[string]Mailbox{
		"support@td.de":     {Address: "support@td.de", Name: "Relay Support", Kind: "support", CreatedAt: now},
		"it@td.de":          {Address: "it@td.de", Name: "IT Support", Kind: "support", CreatedAt: now},
		"alice@example.com": {Address: "alice@example.com", Name: "Alice Meyer", Kind: "customer", CreatedAt: now},
		"bob@example.com":   {Address: "bob@example.com", Name: "Bob Klein", Kind: "customer", CreatedAt: now},
	}
	s.messages = nil
	s.portalTickets = nil
}

// NormalizeAddress lowercases and trims an email address.
func NormalizeAddress(addr string) string {
	return strings.ToLower(strings.TrimSpace(addr))
}

// BaseAddress strips any +subaddress tag from an email address (e.g. support+RT-1@td.de -> support@td.de).
func BaseAddress(addr string) string {
	norm := NormalizeAddress(addr)
	at := strings.LastIndexByte(norm, '@')
	if at <= 0 {
		return norm
	}
	local := norm[:at]
	domain := norm[at+1:]
	if plus := strings.IndexByte(local, '+'); plus >= 0 {
		local = local[:plus]
	}
	return local + "@" + domain
}

// DomainOf returns the domain part of an email address, defaulting to "example.com".
func DomainOf(addr string) string {
	norm := NormalizeAddress(addr)
	if at := strings.LastIndexByte(norm, '@'); at > 0 && at < len(norm)-1 {
		return norm[at+1:]
	}
	return "example.com"
}

// GenerateMessageID creates an RFC 5322-style unique Message-ID header for the given sender address.
func GenerateMessageID(fromAddr string) string {
	return "<sim-" + randomHex(10) + "@" + DomainOf(fromAddr) + ">"
}

// ListMailboxes returns all simulated mailboxes with unread and folder counts.
func (s *Service) ListMailboxes() []MailboxSummary {
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]MailboxSummary, 0, len(s.mailboxes))
	for _, mb := range s.mailboxes {
		sum := MailboxSummary{Mailbox: mb}
		for _, m := range s.messages {
			if m.Mailbox != mb.Address {
				continue
			}
			if m.Folder == "inbox" {
				sum.InboxCount++
				if !m.Read {
					sum.UnreadCount++
				}
			} else if m.Folder == "sent" {
				sum.SentCount++
			}
		}
		out = append(out, sum)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind // "customer" before "support"
		}
		return out[i].Address < out[j].Address
	})
	return out
}

// GetMailbox looks up a mailbox by exact or plus-stripped base address.
func (s *Service) GetMailbox(addr string) (Mailbox, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	mb, ok := s.mailboxes[BaseAddress(addr)]
	return mb, ok
}

// EnsureMailbox creates a mailbox if it does not already exist.
func (s *Service) EnsureMailbox(addr, name, kind string) Mailbox {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ensureMailboxLocked(addr, name, kind)
}

func (s *Service) ensureMailboxLocked(addr, name, kind string) Mailbox {
	base := BaseAddress(addr)
	if mb, ok := s.mailboxes[base]; ok {
		return mb
	}
	if kind != "support" && kind != "customer" {
		kind = "customer"
	}
	displayName := strings.TrimSpace(name)
	if displayName == "" {
		displayName = base
	}
	mb := Mailbox{
		Address:   base,
		Name:      displayName,
		Kind:      kind,
		CreatedAt: time.Now().UTC(),
	}
	s.mailboxes[base] = mb
	return mb
}

// AddMailbox creates a new simulated mailbox, rejecting duplicates or invalid addresses.
func (s *Service) AddMailbox(addr, name, kind string) (Mailbox, error) {
	base := BaseAddress(addr)
	if base == "" || !strings.Contains(base, "@") {
		return Mailbox{}, ErrInvalidInput
	}
	if kind == "" {
		kind = "customer"
	}
	if kind != "customer" && kind != "support" {
		return Mailbox{}, ErrInvalidInput
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.mailboxes[base]; exists {
		return Mailbox{}, ErrConflict
	}
	displayName := strings.TrimSpace(name)
	if displayName == "" {
		displayName = base
	}
	mb := Mailbox{
		Address:   base,
		Name:      displayName,
		Kind:      kind,
		CreatedAt: time.Now().UTC(),
	}
	s.mailboxes[base] = mb
	return mb, nil
}

// DeleteMailbox removes a simulated mailbox and all of its stored messages.
func (s *Service) DeleteMailbox(addr string) error {
	base := BaseAddress(addr)
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.mailboxes[base]; !ok {
		return ErrNotFound
	}
	delete(s.mailboxes, base)
	filtered := s.messages[:0]
	for _, m := range s.messages {
		if m.Mailbox != base {
			filtered = append(filtered, m)
		}
	}
	s.messages = filtered
	return nil
}

// AcceptOutbound stores an outbound email from Relay into recipient inboxes and sender sent folder.
func (s *Service) AcceptOutbound(req OutboundRequest) (OutboundResponse, error) {
	fromAddr := NormalizeAddress(req.From.Address)
	if fromAddr == "" || !strings.Contains(fromAddr, "@") {
		return OutboundResponse{}, ErrInvalidInput
	}
	if len(req.To) == 0 {
		return OutboundResponse{}, ErrInvalidInput
	}
	for _, rcpt := range req.To {
		if strings.TrimSpace(rcpt.Address) == "" || !strings.Contains(rcpt.Address, "@") {
			return OutboundResponse{}, ErrInvalidInput
		}
	}

	now := time.Now().UTC()
	providerID := "sim_msg_" + randomHex(8)
	msgID := strings.TrimSpace(req.MessageID)
	if msgID == "" {
		msgID = "<" + providerID + "@relay.local>"
	}

	toList := cloneAddresses(req.To)
	ccList := cloneAddresses(req.Cc)
	refs := nonNilStrings(req.References)
	headers := nonNilHeaderMap(req.Headers)

	s.mu.Lock()
	defer s.mu.Unlock()

	senderMB := s.ensureMailboxLocked(fromAddr, req.From.Name, "support")
	fromCopy := Address{Name: req.From.Name, Address: fromAddr}
	if fromCopy.Name == "" {
		fromCopy.Name = senderMB.Name
	}

	// Sender Sent folder copy.
	s.messages = append(s.messages, Message{
		ID:                "msg_" + randomHex(8),
		ProviderMessageID: providerID,
		Mailbox:           senderMB.Address,
		Folder:            "sent",
		Read:              true,
		Direction:         "outbound",
		From:              fromCopy,
		ReplyTo:           strings.TrimSpace(req.ReplyTo),
		To:                cloneAddresses(toList),
		Cc:                cloneAddresses(ccList),
		Subject:           req.Subject,
		MessageID:         msgID,
		InReplyTo:         strings.TrimSpace(req.InReplyTo),
		References:        slices.Clone(refs),
		TextBody:          req.TextBody,
		HTMLBody:          req.HTMLBody,
		Headers:           cloneHeaderMap(headers),
		CreatedAt:         now,
	})

	// Recipient Inbox copies (deduped by base mailbox address).
	seen := make(map[string]struct{})
	allRecipients := append(cloneAddresses(toList), ccList...)
	for _, rcpt := range allRecipients {
		if strings.TrimSpace(rcpt.Address) == "" || !strings.Contains(rcpt.Address, "@") {
			continue
		}
		mb := s.ensureMailboxLocked(rcpt.Address, rcpt.Name, "customer")
		if _, dup := seen[mb.Address]; dup {
			continue
		}
		seen[mb.Address] = struct{}{}
		s.messages = append(s.messages, Message{
			ID:                "msg_" + randomHex(8),
			ProviderMessageID: providerID,
			Mailbox:           mb.Address,
			Folder:            "inbox",
			Read:              false,
			Direction:         "outbound",
			From:              fromCopy,
			ReplyTo:           strings.TrimSpace(req.ReplyTo),
			To:                cloneAddresses(toList),
			Cc:                cloneAddresses(ccList),
			Subject:           req.Subject,
			MessageID:         msgID,
			InReplyTo:         strings.TrimSpace(req.InReplyTo),
			References:        slices.Clone(refs),
			TextBody:          req.TextBody,
			HTMLBody:          req.HTMLBody,
			Headers:           cloneHeaderMap(headers),
			CreatedAt:         now,
		})
	}

	return OutboundResponse{
		ProviderMessageID: providerID,
		AcceptedAt:        now,
	}, nil
}

// RecordInbound saves an inbound email (Sim -> Relay) into the sender's Sent folder
// and any matching recipient mailboxes' Inbox.
func (s *Service) RecordInbound(payload InboundPayload, delivery DeliveryStatus) Message {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := payload.ReceivedAt
	if now.IsZero() {
		now = time.Now().UTC()
	}
	senderMB := s.ensureMailboxLocked(payload.From.Address, payload.From.Name, "customer")
	delCopy := delivery

	sentMsg := Message{
		ID:         "msg_" + randomHex(8),
		Mailbox:    senderMB.Address,
		Folder:     "sent",
		Read:       true,
		Direction:  "inbound",
		From:       payload.From,
		To:         cloneAddresses(payload.To),
		Cc:         cloneAddresses(payload.Cc),
		Subject:    payload.Subject,
		MessageID:  payload.MessageID,
		InReplyTo:  payload.InReplyTo,
		References: nonNilStrings(payload.References),
		TextBody:   payload.TextBody,
		HTMLBody:   payload.HTMLBody,
		Headers:    nonNilHeaderMap(payload.Headers),
		Delivery:   &delCopy,
		CreatedAt:  now,
	}
	s.messages = append(s.messages, cloneMessage(sentMsg))

	seen := make(map[string]struct{})
	allRecipients := append(cloneAddresses(payload.To), payload.Cc...)
	for _, rcpt := range allRecipients {
		base := BaseAddress(rcpt.Address)
		if _, exists := s.mailboxes[base]; !exists {
			continue
		}
		if _, dup := seen[base]; dup {
			continue
		}
		seen[base] = struct{}{}
		inboxDel := delivery
		s.messages = append(s.messages, Message{
			ID:         "msg_" + randomHex(8),
			Mailbox:    base,
			Folder:     "inbox",
			Read:       false,
			Direction:  "inbound",
			From:       payload.From,
			To:         cloneAddresses(payload.To),
			Cc:         cloneAddresses(payload.Cc),
			Subject:    payload.Subject,
			MessageID:  payload.MessageID,
			InReplyTo:  payload.InReplyTo,
			References: nonNilStrings(payload.References),
			TextBody:   payload.TextBody,
			HTMLBody:   payload.HTMLBody,
			Headers:    nonNilHeaderMap(payload.Headers),
			Delivery:   &inboxDel,
			CreatedAt:  now,
		})
	}

	return cloneMessage(sentMsg)
}

// ListMessages returns messages filtered by optional mailbox and folder, newest first.
func (s *Service) ListMessages(mailbox, folder string) []Message {
	s.mu.RLock()
	defer s.mu.RUnlock()

	base := ""
	if strings.TrimSpace(mailbox) != "" {
		base = BaseAddress(mailbox)
	}
	folder = strings.ToLower(strings.TrimSpace(folder))

	out := make([]Message, 0)
	for i := len(s.messages) - 1; i >= 0; i-- {
		m := s.messages[i]
		if base != "" && m.Mailbox != base {
			continue
		}
		if folder != "" && m.Folder != folder {
			continue
		}
		out = append(out, cloneMessage(m))
	}
	return out
}

// MarkRead marks a message as read.
func (s *Service) MarkRead(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.messages {
		if s.messages[i].ID == id {
			s.messages[i].Read = true
			return nil
		}
	}
	return ErrNotFound
}

// DeleteMessage deletes a single message by ID.
func (s *Service) DeleteMessage(id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.messages {
		if s.messages[i].ID == id {
			s.messages = append(s.messages[:i], s.messages[i+1:]...)
			return nil
		}
	}
	return ErrNotFound
}

// RecordPortalTicket appends a ticket submission record from the Customer Portal Simulator.
func (s *Service) RecordPortalTicket(rec PortalTicketRecord) PortalTicketRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec.ID == "" {
		rec.ID = "pt_" + randomHex(6)
	}
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	if rec.Tags == nil {
		rec.Tags = []string{}
	}
	if rec.CustomerEmail != "" && strings.Contains(rec.CustomerEmail, "@") {
		s.ensureMailboxLocked(rec.CustomerEmail, rec.CustomerName, "customer")
	}
	s.portalTickets = append(s.portalTickets, clonePortalTicket(rec))
	return clonePortalTicket(rec)
}

// ListPortalTickets returns submitted portal tickets, newest first.
func (s *Service) ListPortalTickets() []PortalTicketRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]PortalTicketRecord, 0, len(s.portalTickets))
	for i := len(s.portalTickets) - 1; i >= 0; i-- {
		out = append(out, clonePortalTicket(s.portalTickets[i]))
	}
	return out
}

func randomHex(numBytes int) string {
	b := make([]byte, numBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func cloneAddresses(in []Address) []Address {
	if len(in) == 0 {
		return []Address{}
	}
	out := make([]Address, len(in))
	copy(out, in)
	return out
}

func nonNilStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	return slices.Clone(in)
}

func nonNilHeaderMap(in map[string]string) map[string]string {
	out := make(map[string]string, len(in))
	maps.Copy(out, in)
	return out
}

func cloneHeaderMap(in map[string]string) map[string]string {
	return nonNilHeaderMap(in)
}

func cloneMessage(m Message) Message {
	m.To = cloneAddresses(m.To)
	m.Cc = cloneAddresses(m.Cc)
	m.References = nonNilStrings(m.References)
	m.Headers = cloneHeaderMap(m.Headers)
	if m.Delivery != nil {
		cp := *m.Delivery
		m.Delivery = &cp
	}
	return m
}

func clonePortalTicket(p PortalTicketRecord) PortalTicketRecord {
	p.Tags = nonNilStrings(p.Tags)
	return p
}
