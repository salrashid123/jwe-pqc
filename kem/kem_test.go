package kem

const (
	bareSeedPublicPEM768  = "../example/certs/pub-ml-kem-768-bare-seed.pem"
	bareSeedPrivatePEM768 = "../example/certs/bare-seed-768.pem"
)

// func TestEncryptDecrypt768(t *testing.T) {

// 	pubPEMBytes, err := os.ReadFile(bareSeedPublicPEM768)
// 	require.NoError(t, err)

// 	privPEMBytes, err := os.ReadFile(bareSeedPrivatePEM768)
// 	require.NoError(t, err)

// 	prov := &kemjwe.MLKEM{
// 		PublicKey: pubPEMBytes,
// 	}

// 	k, err := jwepqc.Encapsulate(&jwepqc.EncapsulateConfig{
// 		Provider:  prov,
// 		Algorithm: jwepqc.MLKEM768_OID,
// 	})
// 	require.NoError(t, err)

// 	dprov := &kemjwe.MLKEM{
// 		PrivateKey: privPEMBytes,
// 	}
// 	rkey, err := jwepqc.Decapsulate(&jwepqc.DecapsulateConfig{
// 		Provider:      dprov,
// 		KEMCipherText: k,
// 		Salt:          salt,
// 		Algorithm:     kemtype,
// 	})

// 	require.NoError(t, err)

// 	require.Equal(t, rkey.DerivedKey, k.DerivedKey)
// }
