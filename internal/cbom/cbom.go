// SPDX-License-Identifier: AGPL-3.0-or-later

// Package cbom exports hosts' cryptographic inventories (internal/cryptoinv)
// as a CycloneDX 1.6 CBOM: one cryptographic-asset component per
// algorithm and protocol in use, with every place it's used as an
// occurrence, plus each certificate served and each public key found.
// Names, sizes and dates only: never a key or a certificate.
package cbom

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/realmwatch/heimdall/internal/cryptoinv"
)

// Host is one host's inventory.
type Host struct {
	Org, Name string
	Inv       *cryptoinv.Inventory
}

type document struct {
	BOMFormat    string      `json:"bomFormat"`
	SpecVersion  string      `json:"specVersion"`
	SerialNumber string      `json:"serialNumber"`
	Version      int         `json:"version"`
	Metadata     metadata    `json:"metadata"`
	Components   []component `json:"components"`
}

type metadata struct {
	Timestamp  string     `json:"timestamp"`
	Tools      tools      `json:"tools"`
	Component  *component `json:"component,omitempty"`
	Properties []property `json:"properties,omitempty"`
}

type tools struct {
	Components []component `json:"components"`
}

type component struct {
	Type             string            `json:"type"`
	BOMRef           string            `json:"bom-ref,omitempty"`
	Name             string            `json:"name"`
	Version          string            `json:"version,omitempty"`
	Description      string            `json:"description,omitempty"`
	CryptoProperties *cryptoProperties `json:"cryptoProperties,omitempty"`
	Evidence         *evidence         `json:"evidence,omitempty"`
	Properties       []property        `json:"properties,omitempty"`
}

type cryptoProperties struct {
	AssetType           string               `json:"assetType"`
	AlgorithmProperties *algorithmProperties `json:"algorithmProperties,omitempty"`
	ProtocolProperties  *protocolProperties  `json:"protocolProperties,omitempty"`
	CertProperties      *certProperties      `json:"certificateProperties,omitempty"`
	MaterialProperties  *materialProperties  `json:"relatedCryptoMaterialProperties,omitempty"`
}

type algorithmProperties struct {
	Primitive                string `json:"primitive"`
	ParameterSetIdentifier   string `json:"parameterSetIdentifier,omitempty"`
	Curve                    string `json:"curve,omitempty"`
	NISTQuantumSecurityLevel *int   `json:"nistQuantumSecurityLevel,omitempty"`
}

type protocolProperties struct {
	Type    string `json:"type"`
	Version string `json:"version,omitempty"`
}

type certProperties struct {
	SubjectName           string `json:"subjectName,omitempty"`
	NotValidAfter         string `json:"notValidAfter,omitempty"`
	SignatureAlgorithmRef string `json:"signatureAlgorithmRef,omitempty"`
	SubjectPublicKeyRef   string `json:"subjectPublicKeyRef,omitempty"`
}

type materialProperties struct {
	Type         string `json:"type"`
	AlgorithmRef string `json:"algorithmRef,omitempty"`
	Size         int    `json:"size,omitempty"`
}

type evidence struct {
	Occurrences []occurrence `json:"occurrences"`
}

type occurrence struct {
	Location string `json:"location"`
}

type property struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// algRef is an algorithm's bom-ref.
func algRef(name string) string { return "crypto/algorithm/" + strings.ToLower(name) }

// primitive is CycloneDX's primitive for an algorithm used in area.
func primitive(it cryptoinv.Item) string {
	switch it.Area {
	case cryptoinv.AreaKex, cryptoinv.AreaTLSGroup, cryptoinv.AreaNginxCurve:
		if it.Family == cryptoinv.FamilyLatticeCyc || it.Family == cryptoinv.FamilyLatticeNTR {
			return "kem"
		}
		return "key-agree"
	case cryptoinv.AreaHostKeyAlg, cryptoinv.AreaPubKeyAlg, cryptoinv.AreaTLSSig, cryptoinv.AreaHostKey, cryptoinv.AreaLogin,
		cryptoinv.AreaTLSKey, cryptoinv.AreaAptKey, cryptoinv.AreaAppKey:
		return "signature"
	case cryptoinv.AreaMAC:
		return "mac"
	}
	switch it.Family {
	case cryptoinv.FamilySymmetric:
		if low := strings.ToLower(it.Name); strings.Contains(low, "gcm") || strings.Contains(low, "chacha") || strings.Contains(low, "poly1305") || strings.HasPrefix(low, "tls_") {
			return "ae"
		}
		return "block-cipher"
	case cryptoinv.FamilyMAC:
		return "mac"
	case cryptoinv.FamilyHash:
		return "hash"
	case cryptoinv.FamilyLatticeCyc, cryptoinv.FamilyLatticeNTR:
		return "kem"
	case cryptoinv.FamilyECDH, cryptoinv.FamilyDH:
		return "key-agree"
	case cryptoinv.FamilyRSA, cryptoinv.FamilyDSA, cryptoinv.FamilyECDSA, cryptoinv.FamilyEdDSA:
		return "signature"
	}
	return "other"
}

// quantumLevel is NIST's post-quantum security category for what it can
// tell: 0 for anything Shor's algorithm breaks, ML-KEM's own levels,
// AES's by key size; nil when unknown.
func quantumLevel(a cryptoinv.Algorithm) *int {
	n := func(v int) *int { return &v }
	low := strings.ToLower(a.Name)
	switch {
	case strings.Contains(low, "mlkem1024") || strings.Contains(low, "ml-dsa-87"):
		return n(5)
	case strings.Contains(low, "mlkem768") || strings.Contains(low, "ml-dsa-65"):
		return n(3)
	case strings.Contains(low, "mlkem512") || strings.Contains(low, "ml-dsa-44"):
		return n(1)
	case a.Hybrid:
		return nil
	case a.QuantumVulnerable:
		return n(0)
	case strings.Contains(low, "aes256") || strings.Contains(low, "aes-256") || strings.Contains(low, "aes_256"):
		return n(5)
	case strings.Contains(low, "aes192") || strings.Contains(low, "aes-192"):
		return n(3)
	case strings.Contains(low, "aes128") || strings.Contains(low, "aes-128") || strings.Contains(low, "aes_128"):
		return n(1)
	}
	return nil
}

// Write emits the CBOM for hosts; subject names the scope (an org, the
// fleet or a host).
func Write(w io.Writer, hosts []Host, subject, toolVersion string, now time.Time) error {
	serial := make([]byte, 16)
	rand.Read(serial)
	serial[6], serial[8] = serial[6]&0x0f|0x40, serial[8]&0x3f|0x80 // UUID v4
	u := hex.EncodeToString(serial)
	doc := document{
		BOMFormat: "CycloneDX", SpecVersion: "1.6", Version: 1,
		SerialNumber: fmt.Sprintf("urn:uuid:%s-%s-%s-%s-%s", u[0:8], u[8:12], u[12:16], u[16:20], u[20:]),
		Metadata: metadata{
			Timestamp:  now.UTC().Format(time.RFC3339),
			Tools:      tools{Components: []component{{Type: "application", Name: "heimdall", Version: toolVersion}}},
			Properties: []property{{"heimdall:scope", subject}, {"heimdall:hosts", fmt.Sprint(len(hosts))}},
		},
		Components: []component{},
	}
	algs := map[string]*component{}
	var order []string
	alg := func(it cryptoinv.Item, where string) string {
		ref := algRef(it.Name)
		c := algs[ref]
		if c == nil {
			c = &component{Type: "cryptographic-asset", BOMRef: ref, Name: it.Name, Description: it.What(), Evidence: &evidence{}}
			if it.Family == cryptoinv.FamilyProtocol {
				typ, ver := "tls", strings.TrimPrefix(strings.ToLower(it.Name), "tlsv")
				if strings.HasPrefix(strings.ToLower(it.Name), "ssl") {
					typ, ver = "tls", strings.ToLower(it.Name)
				}
				c.CryptoProperties = &cryptoProperties{AssetType: "protocol", ProtocolProperties: &protocolProperties{Type: typ, Version: ver}}
			} else {
				ap := &algorithmProperties{Primitive: primitive(it), NISTQuantumSecurityLevel: quantumLevel(it.Algorithm)}
				c.CryptoProperties = &cryptoProperties{AssetType: "algorithm", AlgorithmProperties: ap}
			}
			c.Properties = []property{{"heimdall:status", string(it.Status)}, {"heimdall:family", string(it.Family)}}
			if it.Hybrid {
				c.Properties = append(c.Properties, property{"heimdall:pq_hybrid", "true"})
			}
			if it.CNSA2() {
				c.Properties = append(c.Properties, property{"heimdall:cnsa2", "true"})
			}
			if it.Note != "" {
				c.Properties = append(c.Properties, property{"heimdall:note", it.Note})
			}
			algs[ref] = c
			order = append(order, ref)
		}
		loc := where + " (" + it.Label() + ")"
		if !slices.ContainsFunc(c.Evidence.Occurrences, func(o occurrence) bool { return o.Location == loc }) {
			c.Evidence.Occurrences = append(c.Evidence.Occurrences, occurrence{Location: loc})
		}
		return ref
	}
	var extra []component
	for _, h := range hosts {
		if h.Inv == nil {
			continue
		}
		host := h.Org + "/" + h.Name
		for _, it := range h.Inv.Items {
			if !it.InUse() {
				continue
			}
			ref := alg(it, host+": "+it.Where)
			switch it.Area {
			case cryptoinv.AreaHostKey, cryptoinv.AreaAptKey, cryptoinv.AreaAppKey:
				size := 0
				if _, b, ok := strings.Cut(it.Name, "-"); ok {
					fmt.Sscan(b, &size)
				}
				extra = append(extra, component{Type: "cryptographic-asset", BOMRef: "crypto/key/" + host + "/" + it.Area + "/" + it.Where + "/" + strings.ToLower(it.Name),
					Name: it.Label() + " " + it.Name, Description: host + ": " + it.Where,
					CryptoProperties: &cryptoProperties{AssetType: "related-crypto-material",
						MaterialProperties: &materialProperties{Type: "public-key", AlgorithmRef: ref, Size: size}},
					Properties: []property{{"heimdall:host", host}}})
			}
		}
		for _, r := range append(slices.Clone(h.Inv.TLS), h.Inv.Services...) {
			cp := &certProperties{SubjectName: r.Name}
			if e := r.Expires(); e != nil {
				cp.NotValidAfter = e.UTC().Format(time.RFC3339)
			}
			if r.Sig != nil {
				cp.SignatureAlgorithmRef = algRef(r.Sig.Name)
			}
			if r.Key != nil {
				cp.SubjectPublicKeyRef = algRef(r.Key.Name)
			}
			extra = append(extra, component{Type: "cryptographic-asset", BOMRef: "crypto/certificate/" + host + "/" + r.Name,
				Name: r.Name, Description: host + ": the certificate served for " + r.Name,
				CryptoProperties: &cryptoProperties{AssetType: "certificate", CertProperties: cp},
				Properties:       []property{{"heimdall:host", host}}})
		}
	}
	slices.Sort(order)
	for _, ref := range order {
		doc.Components = append(doc.Components, *algs[ref])
	}
	doc.Components = append(doc.Components, extra...)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}
