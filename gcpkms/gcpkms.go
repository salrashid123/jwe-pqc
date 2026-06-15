package gcpkms

import (
	"context"
	"crypto/mlkem"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"strings"

	kms "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
	jwepqc "github.com/salrashid123/jwe-pqc"
)

type GCPKMSKEM struct {
	jwepqc.KEM
	PublicKey  []byte
	PrivateKey string
	Client     kms.KeyManagementClient
}

func (k *GCPKMSKEM) Encapsulate() (sharedKey []byte, ciphertext []byte, err error) {
	// acquire the ML-kem public key in PEM format
	pubPEMblock, rest := pem.Decode(k.PublicKey)
	if len(rest) != 0 {
		return nil, nil, fmt.Errorf("jwe-pqc: error decoding provided as PEM")
	}
	var pkix jwepqc.PkixPubKey
	if rest, err := asn1.Unmarshal(pubPEMblock.Bytes, &pkix); err != nil {
		return nil, nil, fmt.Errorf("jwe-pqc: error unmarshaling public PEM to asn1: %w", err)
	} else if len(rest) != 0 {
		return nil, nil, fmt.Errorf("jwe-pqc: error unmarshaling publicKey PEM; rest not null")
	}

	var kemCipherText []byte
	var kemSharedSecret []byte

	// initialize an encapsulation key based on the type
	// then acquire the kem ciphertext and the sharedkey
	switch pkix.Algorithm.Algorithm.String() {
	case jwepqc.MLKEM768_OID.String():
		ek, err := mlkem.NewEncapsulationKey768(pkix.PublicKey.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("jwe-pqc: error creating encapsulation key %v", err)
		}
		kemSharedSecret, kemCipherText = ek.Encapsulate()
	case jwepqc.MLKEM1024_OID.String():
		ek, err := mlkem.NewEncapsulationKey1024(pkix.PublicKey.Bytes)
		if err != nil {
			return nil, nil, fmt.Errorf("jwe-pqc: error creating encapsulation key %v", err)
		}
		kemSharedSecret, kemCipherText = ek.Encapsulate()
	default:
		return nil, nil, fmt.Errorf("jwe-pqc: error unsupported algorithm %s", pkix.Algorithm.Algorithm.String())
	}

	return kemSharedSecret, kemCipherText, nil
}

func (k *GCPKMSKEM) Decapsulate(kemCipherText []byte) ([]byte, error) {

	if !strings.HasPrefix(string(k.PrivateKey), "gcpkms://") {
		return nil, fmt.Errorf("jwe-pqc:  unsupported kms prefix %s", string(k.PrivateKey))
	}

	kmsName := strings.TrimPrefix(string(k.PrivateKey), "gcpkms://")
	resp, err := k.Client.Decapsulate(context.Background(), &kmspb.DecapsulateRequest{
		Name:       kmsName,
		Ciphertext: kemCipherText,
	})
	if err != nil {
		return nil, fmt.Errorf("jwe-pqc:  error decapsulating with KMS %v", err)
	}

	return resp.SharedSecret, nil
}
