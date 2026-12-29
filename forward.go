package main

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"image"
	"image/color"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"time"
)

const (
	dialTimeout = 5 * time.Second
	sendTimeout = 30 * time.Second
)

// SendRaw writes a job unchanged to a printer's raw port (Zebra 9100).
func SendRaw(ctx context.Context, p Printer, data []byte) error {
	d := net.Dialer{Timeout: dialTimeout}
	c, err := d.DialContext(ctx, "tcp", p.Address())
	if err != nil {
		return fmt.Errorf("connect to %s: %w", p.Address(), err)
	}
	defer c.Close()
	c.SetWriteDeadline(time.Now().Add(sendTimeout))
	if _, err := c.Write(data); err != nil {
		return fmt.Errorf("send to %s: %w", p.Address(), err)
	}
	return nil
}

// CheckPrinter reports whether a printer's port accepts connections.
func CheckPrinter(ctx context.Context, p Printer) error {
	d := net.Dialer{Timeout: dialTimeout}
	c, err := d.DialContext(ctx, "tcp", p.Address())
	if err != nil {
		return err
	}
	return c.Close()
}

// --- IPP ------------------------------------------------------------------

const (
	ippPrintJob      = 0x0002
	ippTagOperation  = 0x01
	ippTagJob        = 0x02
	ippTagEnd        = 0x03
	ippTagInteger    = 0x21
	ippTagURI        = 0x45
	ippTagName       = 0x42
	ippTagCharset    = 0x47
	ippTagLanguage   = 0x48
	ippTagMimeType   = 0x49
	ippContentType   = "application/ipp"
	ippUserName      = "ZPLPrinterEmulator"
	ippStatusOKLimit = 0x00FF // successful-ok* codes
)

var ippRequestID atomic.Int32

func ippAttr(b *bytes.Buffer, tag byte, name string, value []byte) {
	b.WriteByte(tag)
	binary.Write(b, binary.BigEndian, uint16(len(name)))
	b.WriteString(name)
	binary.Write(b, binary.BigEndian, uint16(len(value)))
	b.Write(value)
}

func ippPrintJobRequest(p Printer, docFormat, jobName string) []byte {
	var b bytes.Buffer
	b.Write([]byte{2, 0}) // IPP 2.0
	binary.Write(&b, binary.BigEndian, uint16(ippPrintJob))
	binary.Write(&b, binary.BigEndian, ippRequestID.Add(1))
	b.WriteByte(ippTagOperation)
	ippAttr(&b, ippTagCharset, "attributes-charset", []byte("utf-8"))
	ippAttr(&b, ippTagLanguage, "attributes-natural-language", []byte("en-us"))
	ippAttr(&b, ippTagURI, "printer-uri", []byte(fmt.Sprintf("ipp://%s%s", p.Address(), p.IPPEndpoint)))
	ippAttr(&b, ippTagName, "requesting-user-name", []byte(ippUserName))
	ippAttr(&b, ippTagName, "job-name", []byte(jobName))
	ippAttr(&b, ippTagMimeType, "document-format", []byte(docFormat))
	b.WriteByte(ippTagJob)
	ippAttr(&b, ippTagInteger, "copies", []byte{0, 0, 0, 1})
	b.WriteByte(ippTagEnd)
	return b.Bytes()
}

// ErrCertificateChanged is returned when a printer shows another certificate
// than the one remembered for it.
var ErrCertificateChanged = errors.New("the printer's certificate has changed, so nothing was sent. " +
	"If the printer was replaced or reset, choose \"Trust new certificate\" for it under Network printers")

// rememberCert records the fingerprint of a printer used for the first time
// and returns the one on record.
type rememberCert func(printerID int, fingerprint string) (string, error)

// newIPPClient returns a client for one job to one printer. It is not shared,
// so that every job's connection goes through checkCertificate.
func newIPPClient(p Printer, remember rememberCert) *http.Client {
	return &http.Client{
		Timeout: sendTimeout,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				// Network printers almost always use self-signed certificates,
				// which the standard check refuses. checkCertificate replaces it.
				InsecureSkipVerify: true,
				VerifyConnection: func(cs tls.ConnectionState) error {
					return checkCertificate(cs, p, remember)
				},
			},
			DialContext:         (&net.Dialer{Timeout: dialTimeout}).DialContext,
			MaxIdleConnsPerHost: 2,
		},
	}
}

// checkCertificate accepts a certificate that a trusted authority issued for
// the printer's address, and otherwise only the one the printer showed the
// first time it was used.
func checkCertificate(cs tls.ConnectionState, p Printer, remember rememberCert) error {
	if len(cs.PeerCertificates) == 0 {
		return errors.New("the printer sent no certificate")
	}
	leaf := cs.PeerCertificates[0]
	inter := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		inter.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: p.IPAddress, Intermediates: inter}); err == nil {
		return nil
	}
	sum := sha256.Sum256(leaf.Raw)
	seen := hex.EncodeToString(sum[:])
	known := p.CertSHA256
	if known == "" {
		var err error
		if known, err = remember(p.PrinterID, seen); err != nil {
			return fmt.Errorf("remember the printer's certificate: %w", err)
		}
	}
	if known != seen {
		return ErrCertificateChanged
	}
	return nil
}

func sendIPP(ctx context.Context, client *http.Client, p Printer, docFormat, jobName string, doc []byte) error {
	scheme := "http"
	if p.UseTLS {
		scheme = "https"
	}
	body := append(ippPrintJobRequest(p, docFormat, jobName), doc...)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s://%s%s", scheme, p.Address(), p.IPPEndpoint), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", ippContentType)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("IPP: HTTP %s", resp.Status)
	}
	head := make([]byte, 8)
	if _, err := io.ReadFull(resp.Body, head); err != nil {
		return fmt.Errorf("IPP: short response: %w", err)
	}
	if status := binary.BigEndian.Uint16(head[2:4]); status > ippStatusOKLimit {
		return fmt.Errorf("IPP: printer returned status 0x%04x", status)
	}
	return nil
}

// SendIPP prints rendered labels on an IPP printer, one job per label, as
// PDF sized to the label, falling back to PNG for printers without PDF.
func SendIPP(ctx context.Context, p Printer, labels []RenderedLabel, dpmm int, remember rememberCert) error {
	client := newIPPClient(p, remember)
	defer client.CloseIdleConnections()
	stamp := time.Now().Format("20060102-150405")
	for i, l := range labels {
		name := fmt.Sprintf("ZPL-Label-%s-%d", stamp, i+1)
		err := sendIPP(ctx, client, p, "application/pdf", name, LabelPDF(l.Image, dpmm))
		if errors.Is(err, ErrCertificateChanged) {
			return ErrCertificateChanged
		}
		if err != nil {
			if perr := sendIPP(ctx, client, p, "image/png", name, l.PNG); perr != nil {
				return fmt.Errorf("%v (PNG fallback: %v)", err, perr)
			}
		}
	}
	return nil
}

// --- PDF ------------------------------------------------------------------

// LabelPDF wraps a label image in a one-page PDF whose page is exactly the
// physical label size at the given density. The image is stored as a 1-bit
// Flate-compressed DeviceGray bitmap, so the file stays small and sharp.
func LabelPDF(img image.Image, dpmm int) []byte {
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	rowLen := (w + 7) / 8
	packed := make([]byte, rowLen*h)
	pal, isPal := img.(image.PalettedImage)
	for y := 0; y < h; y++ {
		row := packed[y*rowLen : (y+1)*rowLen]
		for x := 0; x < w; x++ {
			var white bool
			if isPal {
				white = pal.ColorIndexAt(b.Min.X+x, b.Min.Y+y) == 0
			} else {
				white = color.GrayModel.Convert(img.At(b.Min.X+x, b.Min.Y+y)).(color.Gray).Y >= 128
			}
			if white {
				row[x>>3] |= 0x80 >> (x & 7)
			}
		}
	}
	var z bytes.Buffer
	zw, _ := zlib.NewWriterLevel(&z, zlib.BestSpeed)
	zw.Write(packed)
	zw.Close()

	if dpmm <= 0 {
		dpmm = 8
	}
	ptPerDot := 72 / (25.4 * float64(dpmm))
	pw, ph := float64(w)*ptPerDot, float64(h)*ptPerDot
	content := fmt.Sprintf("q %.3f 0 0 %.3f 0 0 cm /Im0 Do Q", pw, ph)

	var out bytes.Buffer
	var offsets []int
	obj := func(body string, stream []byte) {
		offsets = append(offsets, out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n%s", len(offsets), body)
		if stream != nil {
			out.WriteString("\nstream\n")
			out.Write(stream)
			out.WriteString("\nendstream")
		}
		out.WriteString("\nendobj\n")
	}
	out.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
	obj("<< /Type /Catalog /Pages 2 0 R >>", nil)
	obj("<< /Type /Pages /Kids [3 0 R] /Count 1 >>", nil)
	obj(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.3f %.3f] /Resources << /XObject << /Im0 5 0 R >> >> /Contents 4 0 R >>", pw, ph), nil)
	obj(fmt.Sprintf("<< /Length %d >>", len(content)), []byte(content))
	obj(fmt.Sprintf("<< /Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace /DeviceGray /BitsPerComponent 1 /Filter /FlateDecode /Length %d >>", w, h, z.Len()), z.Bytes())
	xref := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", len(offsets)+1)
	for _, o := range offsets {
		fmt.Fprintf(&out, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets)+1, xref)
	return out.Bytes()
}
