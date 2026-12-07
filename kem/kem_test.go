package kem

import (
	"bytes"
	"os"
	"testing"

	jwepqc "github.com/salrashid123/jwe-pqc"
	"github.com/stretchr/testify/require"
)

const (
	bareSeedPublicPEM768  = "../example/certs/pub-ml-kem-768-bare-seed.pem"
	bareSeedPrivatePEM768 = "../example/certs/priv-ml-kem-768-bare-seed.pem"
)

func TestEncryptDecrypt768(t *testing.T) {

	pubPEMBytes, err := os.ReadFile(bareSeedPublicPEM768)
	require.NoError(t, err)

	privPEMBytes, err := os.ReadFile(bareSeedPrivatePEM768)
	require.NoError(t, err)

	prov, err := NewKEM(pubPEMBytes, nil)
	require.NoError(t, err)

	k, err := jwepqc.Encapsulate(&jwepqc.EncapsulateConfig{
		Provider:  prov,
		Algorithm: jwepqc.MLKEM768_OID,
	})
	require.NoError(t, err)

	dprov, err := NewKEM(nil, privPEMBytes)
	require.NoError(t, err)

	rkey, err := jwepqc.Decapsulate(&jwepqc.DecapsulateConfig{
		Provider:      dprov,
		KEMCipherText: k.KEMCipherText,
		Salt:          k.Salt,
		Algorithm:     jwepqc.MLKEM768_OID,
	})

	require.NoError(t, err)

	require.True(t, bytes.Equal(rkey.DerivedKey, k.DerivedKey))
}
