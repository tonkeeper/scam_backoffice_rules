package scam_backoffice_rules

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIsUnverifiedJetton(t *testing.T) {
	mtonga := mustParseAccountID("0:ee1a0a9953bfc012088ec047be69ba3321e7eea1a8ab4d62cec9dedcfdff0687")
	other := mustParseAccountID("0:729c13b6df2c07cbf0a06ab63d34af454f3d320ec1bcd8fb5c6d24d0806a17c2")

	require.True(t, IsUnverifiedJetton(mtonga.workchain, mtonga.address))
	require.False(t, IsUnverifiedJetton(-1, mtonga.address))
	require.False(t, IsUnverifiedJetton(other.workchain, other.address))

	// it is not a scam mark, and copies of the symbol are still blacklisted
	verifier := JettonVerifier{}
	verifier.updateJettons([]jetton{{Name: "Make TON Great Again", Symbol: "MTONGA", Address: mtonga}})
	require.False(t, verifier.IsBlacklisted(mtonga.workchain, mtonga.address, "MTONGA"))
	require.True(t, verifier.IsBlacklisted(other.workchain, other.address, "MTONGA"))
}
