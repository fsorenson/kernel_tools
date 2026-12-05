/*
 * Stage 1.5 caller enumeration + write-side pre-filter probe.
 *
 * Contains one static function (static_helper) with exactly two callers:
 * one that guards the argument before the call and one that does not.
 * A non-static function (non_static_helper) is present to verify that
 * is_static_fn() correctly distinguishes static from non-static.
 */

typedef unsigned short u16;
typedef unsigned int   u32;
typedef u16 __le16;

struct hdr { __le16 len; __le16 cmd; };

extern u16   le16_to_cpu(u16);
extern void *kmalloc(unsigned long, int);
#define GFP_KERNEL 0

/* ── The function under enumeration ── */

static void *static_helper(struct hdr *h, u32 extra)
{
	u16 len = le16_to_cpu(h->len);
	return kmalloc(len + extra, GFP_KERNEL);
}

/* ── Caller 1: guarded ── */

void caller_guarded(struct hdr *h)
{
	u16 len = le16_to_cpu(h->len);
	if (len > 256)
		return;
	static_helper(h, 0);
}

/* ── Caller 2: unguarded ── */

void caller_unguarded(struct hdr *h)
{
	static_helper(h, 8);
}

/* ── Non-static function: should NOT be considered a closed call set ── */

void non_static_helper(struct hdr *h, u32 extra)
{
	u16 len = le16_to_cpu(h->len);
	(void)kmalloc(len + extra, GFP_KERNEL);
}

/* ── Static function where ALL callers guard before calling ── */

static void *all_guarded_helper(struct hdr *h)
{
	u16 len = le16_to_cpu(h->len);
	return kmalloc(len, GFP_KERNEL);
}

void caller_c_guarded(struct hdr *h)
{
	u16 len = le16_to_cpu(h->len);
	if (len > 512)
		return;
	all_guarded_helper(h);
}

void caller_d_guarded(struct hdr *h)
{
	u16 len = le16_to_cpu(h->len);
	if (len > 1024)
		return;
	all_guarded_helper(h);
}

/* ── Write-side pre-filter: driver TX-path indicator ── */

/*
 * Stub for ieee80211_tx_status_irqsafe — a mac80211 TX status reporting
 * function that only appears in wireless driver TX completion paths.
 * Its presence in a function body marks the function as write-side.
 */
struct ieee80211_hw;
struct sk_buff;
extern void ieee80211_tx_status_irqsafe(struct ieee80211_hw *hw,
                                         struct sk_buff *skb);

/*
 * This function both reads a tainted field (would generate a Cat B finding)
 * AND calls ieee80211_tx_status_irqsafe — a confirmed TX-path indicator.
 * _fn_is_write_path() must return True; annotate_findings() must set
 * is_request_builder=True on all its findings.
 */
static void *tx_path_with_taint(struct hdr *h, struct ieee80211_hw *hw,
                                 struct sk_buff *skb)
{
	u16 len = le16_to_cpu(h->len);
	ieee80211_tx_status_irqsafe(hw, skb);  /* TX-path indicator */
	return kmalloc(len, GFP_KERNEL);       /* tainted size — finding generated */
}

/*
 * Caller exists so tx_path_with_taint is reachable; keeps the probe valid.
 */
void tx_path_caller(struct hdr *h, struct ieee80211_hw *hw, struct sk_buff *skb)
{
	tx_path_with_taint(h, hw, skb);
}
