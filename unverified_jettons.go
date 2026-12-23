package scam_backoffice_rules

// unverifiedJettons lists well-known jettons that must not be shown as verified, although
// https://github.com/tonkeeper/ton-assets has them. They stay there so that jettons copying
// their symbol are still blacklisted. This is not a scam mark: holders keep seeing the jetton.
var unverifiedJettons = map[accountID]struct{}{
	// MTONGA: its Virtual LP v1 contract was exploited on 2026-12-21, and DeDust takes the
	// payment for it but cannot pay the jettons out.
	mustParseAccountID("0:ee1a0a9953bfc012088ec047be69ba3321e7eea1a8ab4d62cec9dedcfdff0687"): {},
}

// IsUnverifiedJetton returns true if the jetton must not be shown as verified
// even when it is in the list of well-known jettons.
func IsUnverifiedJetton(workchain int32, address [32]byte) bool {
	_, ok := unverifiedJettons[accountID{workchain: workchain, address: address}]
	return ok
}

func mustParseAccountID(s string) accountID {
	id, err := parseAccountID(s)
	if err != nil {
		panic(err)
	}
	return id
}
