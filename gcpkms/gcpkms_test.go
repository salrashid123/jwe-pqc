package gcpkms

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	kms "cloud.google.com/go/kms/apiv1"
	jwepqc "github.com/salrashid123/jwe-pqc"
	"github.com/stretchr/testify/require"
)

var ()

const (
	kmsPrivateKey = "gcpkms://projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_1/cryptoKeyVersions/1"
	kmsPublicKey  = "../example/certs/pub-ml-kem-768-kms.pem"
)

func TestEncryptDecryptGCPKMS(t *testing.T) {

	pubPEMBytes, err := os.ReadFile(kmsPublicKey)
	require.NoError(t, err)

	saJSON := os.Getenv("CICD_SA_JSON")

	tempDir := t.TempDir()
	filePath := filepath.Join(tempDir, "cert.json")

	err = os.WriteFile(filePath, []byte(saJSON), 0644)
	require.NoError(t, err)

	os.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filePath)

	ctx := context.Background()
	client, err := kms.NewKeyManagementClient(ctx)
	require.NoError(t, err)
	defer client.Close()

	prov, err := NewKEM(pubPEMBytes, "", nil)
	require.NoError(t, err)

	k, err := jwepqc.Encapsulate(&jwepqc.EncapsulateConfig{
		Provider:  prov,
		Algorithm: jwepqc.MLKEM768_OID,
	})
	require.NoError(t, err)

	dprov, err := NewKEM(pubPEMBytes, kmsPrivateKey, client)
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
