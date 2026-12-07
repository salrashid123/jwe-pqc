package awskms

import (
	"bytes"
	"context"
	"os"
	"testing"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	jwepqc "github.com/salrashid123/jwe-pqc"
	"github.com/stretchr/testify/require"
)

var ()

const (
	awsconfigkmsKeyURI = "awskms://arn:aws:kms:us-east-2:291738886548:key/44bf6a95-1106-42bc-b6d8-fe1fc724c3f7"
	awskmsPublicKey    = "../example/certs/pub-ml-kem-768-public-awskms.pem"
)

func TestEncryptDecryptAWSKMS(t *testing.T) {

	pubBytes, err := os.ReadFile(awskmsPublicKey)
	require.NoError(t, err)

	access_key_id := os.Getenv("CICD_AWS_ACCESS_KEY")
	access_secret_id := os.Getenv("CICD_AWS_ACCESS_SECRET")
	aws_region := os.Getenv("CICD_AWS_REGION")

	os.Setenv("AWS_ACCESS_KEY_ID", access_key_id)
	os.Setenv("AWS_SECRET_ACCESS_KEY", access_secret_id)
	os.Setenv("AWS_REGION", aws_region)

	prov, err := NewKEM(pubBytes, "", nil)
	require.NoError(t, err)

	k, err := jwepqc.Encapsulate(&jwepqc.EncapsulateConfig{
		Provider:  prov,
		Algorithm: jwepqc.MLKEM768_OID,
	})
	require.NoError(t, err)

	cfg, err := config.LoadDefaultConfig(context.TODO())
	require.NoError(t, err)

	kmsClient := kms.NewFromConfig(cfg)
	dprov, err := NewKEM(nil, awsconfigkmsKeyURI, kmsClient)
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
