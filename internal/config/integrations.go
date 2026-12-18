// SPDX-License-Identifier: AGPL-3.0-or-later

package config

import (
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// ChangeLink is a link from findings to a change-management tool, which
// drafts the fix there ("Fix" on host pages). Heimdall only builds the
// link: it sends the tool nothing and holds no credential for it.
type ChangeLink struct {
	// URL is an https template with {org}, {host}, {package} and
	// {finding} placeholders (finding ids, comma-separated); "" is off.
	URL string `toml:"url"`
	// UpdatesURL is an https template with {org} and {host} placeholders,
	// for "Install all updates": the tool drafts every pending update on
	// the host, so no finding ids are involved. "" is off.
	UpdatesURL string `toml:"updates_url"`
	// CollectorURL is an https template with {org} and {host} placeholders,
	// for "Update collector" on a host whose collector is behind. "" is off.
	CollectorURL string `toml:"collector_url"`
	// ActionURL is an https template with {org}, {host}, {action} and
	// {params} placeholders, for every other change a host page can propose.
	// {params} is the action's own query parameters. "" is off.
	ActionURL string `toml:"action_url"`
	Label     string `toml:"label"` // a package link's text; "" is "Fix"
	// AgentService is the systemd service (named *-agent) the tool runs on
	// servers. Set, the host list gets a column showing where it's
	// installed. "" is off.
	AgentService string `toml:"agent_service"`
	// CollectorUpgradeAction says the tool supports the collector.upgrade
	// action (ActionURL, {params} hosts=<names>): the host list then offers
	// one link per org for every host whose collector is behind.
	CollectorUpgradeAction bool `toml:"collector_upgrade_action"`
	// BulkActions are the actions the tool takes for several hosts in one
	// link (ActionURL, {host} empty, {params} hosts=<names>): a patch
	// plan's bulk buttons are offered only for these. collector.upgrade is
	// also on with CollectorUpgradeAction.
	BulkActions []string `toml:"bulk_actions"`
}

// BulkActionNames are the actions Heimdall can propose for several hosts
// at once: a patch plan's, in its column order, then /crypto's, then
// /apt-keys'. Every fix the web package marks bulk must be here, or the
// hub refuses a config that lists it (TestBulkFixesAreConfigurable).
var BulkActionNames = []string{"updates.install", "system.reboot", "kernel.remove", "collector.upgrade",
	"php.source.sury_org", "nginx.source.nginx_org", "service.restart", "nodejs.default_upgrade",
	"nginx.tls_profile", "ssh.hostkey_remove", "nginx.tls_pq", "nginx.tls_log",
	"apt.repo_key"}

// DefaultBulkActions are BulkActions when they aren't set: what the tool
// took for several hosts when the setting was added.
var DefaultBulkActions = []string{"updates.install", "php.source.sury_org"}

// Bulk reports whether the tool takes action for several hosts at once.
func (c ChangeLink) Bulk(action string) bool {
	return slices.Contains(c.BulkActions, action) || (action == "collector.upgrade" && c.CollectorUpgradeAction)
}

var agentServiceRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,121}-agent$`)

// DefaultChangeLabel is ChangeLink.Label when it isn't set.
const DefaultChangeLabel = "Fix"

// ChangePlaceholders are the placeholders a ChangeLink URL may use.
var ChangePlaceholders = []string{"{org}", "{host}", "{package}", "{finding}"}

// UpdatesPlaceholders are the placeholders a ChangeLink UpdatesURL may use.
var UpdatesPlaceholders = []string{"{org}", "{host}"}

// ActionPlaceholders are the placeholders a ChangeLink ActionURL may use.
var ActionPlaceholders = []string{"{org}", "{host}", "{action}", "{params}"}

// LinkLabel is Label, or DefaultChangeLabel.
func (c ChangeLink) LinkLabel() string {
	if c.Label == "" {
		return DefaultChangeLabel
	}
	return c.Label
}

var bracesRe = regexp.MustCompile(`\{[^}]*\}`)

func (c ChangeLink) validate(add func(string, ...any)) {
	if n := utf8.RuneCountInString(c.Label); n > 24 || strings.ContainsFunc(c.Label, func(r rune) bool { return r < ' ' || r == 0x7f }) {
		add("change_link.label: at most 24 printable characters")
	}
	if c.AgentService != "" && !agentServiceRe.MatchString(c.AgentService) {
		add(`change_link.agent_service: a systemd service name ending in -agent, without ".service", e.g. "my-agent"`)
	}
	for _, a := range c.BulkActions {
		if !slices.Contains(BulkActionNames, a) {
			add("change_link.bulk_actions: unknown action %q (known: %s)", a, strings.Join(BulkActionNames, ", "))
		}
	}
	validateLinkTemplate("change_link.url", c.URL, ChangePlaceholders, add)
	validateLinkTemplate("change_link.updates_url", c.UpdatesURL, UpdatesPlaceholders, add)
	validateLinkTemplate("change_link.collector_url", c.CollectorURL, UpdatesPlaceholders, add)
	validateLinkTemplate("change_link.action_url", c.ActionURL, ActionPlaceholders, add)
}

func validateLinkTemplate(key, tmpl string, placeholders []string, add func(string, ...any)) {
	if tmpl == "" {
		return
	}
	for _, p := range bracesRe.FindAllString(tmpl, -1) {
		if !slices.Contains(placeholders, p) {
			add("%s: unknown placeholder %s (use %s)", key, p, strings.Join(placeholders, ", "))
			return
		}
	}
	filled := bracesRe.ReplaceAllString(tmpl, "x")
	if u, err := url.Parse(filled); err != nil || !httpsOrLoopback(u) || u.User != nil || u.Fragment != "" {
		add("%s: must be an https URL (plain http only for loopback), with no credentials or #fragment", key)
	}
}

// ReportWebhook posts a signed report.received event to URL each time a
// host's report is accepted, so another tool knows when to read the
// host's findings again. The event carries no inventory or findings. The
// signing secret is a systemd credential, stored with
// `heimdall report-webhook set`, never in this file.
type ReportWebhook struct {
	URL string `toml:"url"` // "" is off
}

func (w ReportWebhook) validate(add func(string, ...any)) {
	if w.URL == "" {
		return
	}
	if u, err := url.Parse(w.URL); err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		add("report_webhook.url: must be an https URL with no credentials or #fragment")
	}
}

func httpsOrLoopback(u *url.URL) bool {
	switch {
	case u.Hostname() == "":
		return false
	case u.Scheme == "https":
		return true
	}
	h := u.Hostname()
	return u.Scheme == "http" && (h == "localhost" || h == "127.0.0.1" || h == "::1")
}
