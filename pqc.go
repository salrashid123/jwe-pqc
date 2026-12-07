package jwepqc

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/asn1"
	"encoding/base64"
	"fmt"
	"io"

	"github.com/lestrrat-go/jwx/v3/jwe"
	"golang.org/x/crypto/hkdf"
)

const ()

type KEMType int

type KEM interface {
	Encapsulate() (sharedKey []byte, ciphertext []byte, err error)
	Decapsulate(kemCipherText []byte) ([]byte, error)
	GetOID() asn1.ObjectIdentifier
	GetSubjectPublicKeyInfo() *SubjectPublicKeyInfo
	GetPrivateKeyInfo() (*PrivateKeyInfo, error)
}

// configuration  for sealing data
type EncapsulateConfig struct {
	Algorithm asn1.ObjectIdentifier
	Provider  KEM
}

type EncapsulateResponse struct {
	DerivedKey    []byte // Derived key from sharedSecret
	KEMCipherText []byte // KEM Ciphertext
	Salt          []byte // salt used in HKDF
	Alg           string
	Headers       jwe.Headers
}

type DecapsulateConfig struct {
	Algorithm     asn1.ObjectIdentifier
	KEMCipherText []byte // kem ciphertext
	Salt          []byte // salt used in HKDF
	Provider      KEM
}

type DecapsulateResponse struct {
	DerivedKey []byte // Derived key from sharedSecret
}

// encrypts some data using PQC public key
func Encapsulate(val *EncapsulateConfig) (EncapsulateResponse, error) {

	var kemCipherText []byte
	var kemSharedSecret []byte

	kemSharedSecret, kemCipherText, err := val.Provider.Encapsulate()
	if err != nil {
		return EncapsulateResponse{}, fmt.Errorf("jwe-pqc: error encapsulating %v", err)
	}

	// run a kdf on the sharedSecret
	salt := make([]byte, sha256.New().Size())
	_, err = rand.Read(salt)
	if err != nil {
		return EncapsulateResponse{}, fmt.Errorf("jwe-pqc: error generating salt %v", err)
	}

	kdf := hkdf.New(sha256.New, kemSharedSecret, salt, nil)
	derivedKey := make([]byte, 32)
	_, err = io.ReadFull(kdf, derivedKey)
	if err != nil {
		return EncapsulateResponse{}, fmt.Errorf("jwe-pqc: error deriving key %v", err)
	}

	var alg string

	switch val.Algorithm.String() {
	case MLKEM768_OID.String():
		alg = MLKEM768
	case MLKEM1024_OID.String():
		alg = MLKEM1024
	default:
		return EncapsulateResponse{}, fmt.Errorf("jwe-pqc: error unsupported algorithm %s", val.Algorithm.String())
	}

	h := jwe.NewHeaders()
	h.Set("ek", base64.StdEncoding.EncodeToString(kemCipherText))
	h.Set("pqc_salt", base64.StdEncoding.EncodeToString(salt))
	h.Set("pqc_alg", alg)

	return EncapsulateResponse{
		DerivedKey:    derivedKey,
		KEMCipherText: kemCipherText,
		Salt:          salt,
		Alg:           alg,
		Headers:       h,
	}, nil
}

// encrypts some data using PQC private key
func Decapsulate(val *DecapsulateConfig) (DecapsulateResponse, error) {

	// decapsulate the sharedKey from the kemCipherText
	sharedKey, err := val.Provider.Decapsulate(val.KEMCipherText)
	if err != nil {
		return DecapsulateResponse{}, fmt.Errorf("jwe-pqc: error decapsulating %v", err)
	}

	// run a kdf
	kdf := hkdf.New(sha256.New, sharedKey, val.Salt, nil)
	derivedKey := make([]byte, 32)
	_, err = io.ReadFull(kdf, derivedKey)
	if err != nil {
		return DecapsulateResponse{}, fmt.Errorf("jwe-pqc: error deriving key %v", err)
	}

	return DecapsulateResponse{
		DerivedKey: derivedKey,
	}, nil
}
