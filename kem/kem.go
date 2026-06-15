package kem

import (
	"crypto/mlkem"
	"encoding/asn1"
	"encoding/pem"
	"fmt"

	jwepqc "github.com/salrashid123/jwe-pqc"
)

const ()

type MLKEM struct {
	jwepqc.KEM
	PublicKey  []byte
	PrivateKey []byte
}

func (k *MLKEM) Encapsulate() (sharedKey []byte, ciphertext []byte, err error) {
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

func (k *MLKEM) Decapsulate(kemCipherText []byte) ([]byte, error) {
	prPEMblock, rest := pem.Decode(k.PrivateKey)
	if len(rest) != 0 {
		return nil, fmt.Errorf("jwe-pqc: error decoding PEM:")
	}

	var prkix jwepqc.PkixPrivKey
	if rest, err := asn1.Unmarshal(prPEMblock.Bytes, &prkix); err != nil {
		return nil, fmt.Errorf("jwe-pqc: failed to unmarshal private key %v", err)
	} else if len(rest) != 0 {
		return nil, fmt.Errorf("jwe-pqc: failed to decode private key PEM rest")
	}

	// now create a decapsulationKey based on the declared type
	//  then acquire the raw (decrypted) sharedKey
	var sharedKey []byte
	switch prkix.Algorithm.Algorithm.String() {
	case jwepqc.MLKEM768_OID.String():
		dk, err := mlkem.NewDecapsulationKey768(prkix.PrivateKey)
		if err != nil {
			return nil, fmt.Errorf("jwe-pqc: error reading mlkem private PEM: %w", err)
		}

		sharedKey, err = dk.Decapsulate(kemCipherText)
		if err != nil {
			return nil, fmt.Errorf("jwe-pqc: error decapsulating: %w", err)
		}
	case jwepqc.MLKEM1024_OID.String():
		dk, err := mlkem.NewDecapsulationKey1024(prkix.PrivateKey)
		if err != nil {
			return nil, fmt.Errorf("jwe-pqc: error reading mlkem private PEM: %w", err)
		}

		sharedKey, err = dk.Decapsulate(kemCipherText)
		if err != nil {
			return nil, fmt.Errorf("jwe-pqc: error decapsulating: %w", err)
		}
	default:
		return nil, fmt.Errorf("jwe-pqc: error unsupported algorithm %s", prkix.Algorithm.Algorithm.String())
	}

	return sharedKey, nil
}
