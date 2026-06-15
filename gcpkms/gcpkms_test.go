package gcpkms

var ()

const (
	kmsPrivateKey = "gcpkms://projects/core-eso/locations/global/keyRings/kem_kr/cryptoKeys/kem_key_1/cryptoKeyVersions/1"
	kmsPublicKey  = "../example/certs/pub-ml-kem-768-kms.pem"
)

// func TestEncryptDecryptGCPKMS(t *testing.T) {

// 	pubPEMBytes, err := os.ReadFile(kmsPublicKey)
// 	require.NoError(t, err)

// 	saJSON := os.Getenv("CICD_SA_JSON")

// 	tempDir := t.TempDir()
// 	filePath := filepath.Join(tempDir, "cert.json")

// 	err = os.WriteFile(filePath, []byte(saJSON), 0644)
// 	require.NoError(t, err)

// 	os.Setenv("GOOGLE_APPLICATION_CREDENTIALS", filePath)
// 	k, err := jwepqc.Encapsulate(&jwepqc.EncapsulateConfig{
// 		PublicKey: pubPEMBytes,
// 		Type:      jwepqc.MLKEM_768,
// 	})
// 	require.NoError(t, err)

// 	rkey, err := jwepqc.Decapsulate(&jwepqc.DecapsulateConfig{
// 		PrivateKey:    []byte(kmsPrivateKey),
// 		KEMCipherText: k.KEMCipherText,
// 		Salt:          k.Salt,
// 		Type:          jwepqc.MLKEM_768,
// 		GCPKMS:        true,
// 	})
// 	require.NoError(t, err)

// 	require.Equal(t, rkey.DerivedKey, k.DerivedKey)
// }
