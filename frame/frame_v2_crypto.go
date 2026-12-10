package frame

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"errors"
	"fmt"

	"github.com/mycoria/crop"
	"github.com/mycoria/mycoria/m"
	"github.com/mycoria/mycoria/state"
)

// Crypto means Cryptography.

// signatureContext separates the signatures of frames from every other
// signature of a router's identity.
const signatureContext = "mycoria frame v2"

var (
	errAlreadySigned = errors.New("frame is already (or was previously) signed")
	errAlreadySealed = errors.New("frame is already (or was previously) sealed")
	errNotSealed     = errors.New("frame is not sealed")
)

// Seal signs or encrypts the frame using the given session. When the session
// cipher needs a new key, it drops the session's keys.
func (f *FrameV2) Seal(s *state.Session) error {
	switch class := f.MessageType().Class(); class {
	case MessageClassSigned:
		// Check for reuse before setting the time, which the signature covers.
		if f.signed() {
			return errAlreadySigned
		}
		f.SetSequenceTime(s.Signing().Seq().Next())
		err := f.Sign(s.Signing().RouterKey())
		if err != nil {
			return fmt.Errorf("sign: %w", err)
		}
		return nil

	case MessageClassPriorityEncrypted, MessageClassEncrypted:
		enc := s.Encryption()
		err := f.seal(enc, class == MessageClassPriorityEncrypted)
		if err != nil {
			// A cipher that needs a new key seals nothing more: drop the keys,
			// so that the next frame to the router sets up new ones.
			if errors.Is(err, crop.ErrNewKeyNeeded) {
				s.DropEncryptionSession(enc)
			}
			return err
		}
		s.RecordKeysUsed()
		return nil

	case MessageClassUnknown:
		fallthrough
	default:
		return errors.New("unknown message class")
	}
}

// Unseal verifies or decrypts the frame using the given session. A sealed
// frame that fails to unseal is unusable, as its sealed message may be
// cleared: drop it. When a sealed frame's ack lags so far behind the frames
// sealed in its class that the router may soon open none of them, it drops
// the session's keys; see state.EncryptionSession.AckBehind. So it does when
// frames keep failing to open under keys that never opened one; see
// state.ErrKeysDoNotOpen.
func (f *FrameV2) Unseal(s *state.Session) error {
	switch class := f.MessageType().Class(); class {
	case MessageClassSigned:
		key, err := s.Signing().RemoteKey()
		if err != nil {
			return err
		}
		err = f.Verify(key)
		if err != nil {
			return fmt.Errorf("verify: %w", err)
		}
		return s.CheckSignedTime(f.SequenceTime())

	case MessageClassPriorityEncrypted, MessageClassEncrypted:
		prio := class == MessageClassPriorityEncrypted
		enc := s.Encryption()
		err := f.open(enc, prio)
		if err != nil {
			// Frames that keep failing to open under keys that never opened
			// one show that the router seals with other keys: drop them, so
			// that the next frame to the router sets up new ones at both. If
			// none goes to the router, its next frame here gets "no
			// encryption keys", upon which it sets up new ones.
			if errors.Is(err, state.ErrKeysDoNotOpen) {
				s.DropEncryptionSession(enc)
			}
			return fmt.Errorf("decrypt: %w", err)
		}
		s.RecordKeysUsed()
		// If the router's ack lags so far behind what this router sealed in
		// the class that the router may soon open none of it, drop the keys,
		// so that the next frame to the router sets up new ones. The frame
		// itself opened.
		if enc.AckBehind(prio, f.Ack()) {
			s.DropEncryptionSession(enc)
		}
		return nil

	case MessageClassUnknown:
		fallthrough
	default:
		return errors.New("unknown message class")
	}
}

// Sign signs the frame with the private key pair, which has no signature
// options: with the frames' signature context, of everything before the
// signature, with the TTL and the flow control flags zeroed, as switch hops
// change them. It sets the signature length first, so that the signature
// covers it, and moves the frame into a larger pooled slice when the
// signature takes more room than the frame reserved. It fails for a frame
// that is not of a signed message type, or signed already, for a key pair
// type whose signatures frames cannot carry (see frameSignatureSize), and for
// a signed frame over MaxFrameSize.
func (f *FrameV2) Sign(key crop.KeyPair) error {
	if f.MessageType().Class() != MessageClassSigned {
		return errors.New("frame is not of a signed message type")
	}
	if f.signed() {
		return errAlreadySigned
	}
	if key == nil {
		return errors.New("no key")
	}
	sigSize, err := frameSignatureSize(key.Type())
	if err != nil {
		return err
	}
	kp, err := frameKeyPair(key)
	if err != nil {
		return err
	}

	// Make room for the signature after its length: move the appendix.
	sigIndex := f.dataEnd + frameV2SigLengthSize
	appendix := len(f.data) - f.appendixIndex
	end := sigIndex + sigSize + appendix
	if end > MaxFrameSize {
		return fmt.Errorf("signed frame of %d bytes exceeds %d", end, MaxFrameSize)
	}
	err = f.makeRoom(end)
	if err != nil {
		return err
	}
	f.data = f.pooledData(end)
	copy(f.data[sigIndex+sigSize:], f.data[f.appendixIndex:f.appendixIndex+appendix])
	m.PutUint16(f.data[f.dataEnd:sigIndex], uint16(sigSize)) //nolint:gosec // frameSignatureSize's sizes are under 0xFFFF.

	done := f.putFieldsIntoCryptoState()
	sig, err := kp.Sign(f.data[:sigIndex])
	done()
	if err == nil && len(sig) != sigSize {
		err = fmt.Errorf("signature of %d bytes, want %d", len(sig), sigSize)
	}
	if err != nil {
		// Restore the frame as it was.
		clear(f.data[f.dataEnd:sigIndex])
		copy(f.data[f.appendixIndex:], f.data[sigIndex+sigSize:end])
		f.data = f.data[:f.appendixIndex+appendix]
		return err
	}
	copy(f.data[sigIndex:], sig)
	f.appendixIndex = sigIndex + sigSize
	return nil
}

// frameSignatureSize returns the size of the signatures that keys of the key
// pair type make, which Sign puts into the signature length before it signs,
// so that the signature covers its length.
func frameSignatureSize(t crop.KeyPairType) (int, error) {
	switch t {
	case crop.KeyPairTypeEd25519:
		return ed25519.SignatureSize, nil
	case crop.KeyPairTypeMLDSA65Ed25519:
		// RFC 10073: the ML-DSA signature, then the Ed25519 one.
		return mldsa.MLDSA65().SignatureSize() + ed25519.SignatureSize, nil
	case crop.KeyPairTypeMLDSA87ECDSAP521:
		// TODO(identities): sign frames with ML-DSA-87+ECDSA-P521 keys, whose
		// DER-encoded ECDSA signatures vary in length, so that their size is
		// not known before the signature that covers it is made — waits on
		// the maintainer's choice of how frames sign such signatures.
		return 0, fmt.Errorf("frames cannot be signed with %s keys yet", t)
	default:
		return 0, fmt.Errorf("frames cannot be signed with %s keys", t)
	}
}

// Verify verifies the signature of the frame with the public key, which has
// no signature options; see Sign. It checks nothing of the key itself: pass
// the key of a verified address, see m.PublicAddress.VerifiedKey. It fails
// for a nil key.
func (f *FrameV2) Verify(key crop.KeyPair) error {
	if f.MessageType().Class() != MessageClassSigned {
		return errors.New("frame is not of a signed message type")
	}
	if key == nil {
		return errors.New("no key")
	}
	kp, err := frameKeyPair(key)
	if err != nil {
		return err
	}

	sigIndex := f.dataEnd + frameV2SigLengthSize
	done := f.putFieldsIntoCryptoState()
	err = kp.Verify(f.data[:sigIndex], f.data[sigIndex:f.appendixIndex])
	done()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrVerificationFailed, err)
	}
	return nil
}

// frameKeyPair returns the key pair that signs or verifies frames with the
// frames' signature context.
func frameKeyPair(key crop.KeyPair) (crop.KeyPair, error) {
	signer, err := crop.WithSignatureOptions(key, crop.SignatureOptions{Context: []byte(signatureContext)})
	if err != nil {
		return nil, fmt.Errorf("set signature context: %w", err)
	}
	return signer, nil
}

// signed returns whether a signed frame carries a signature length, which
// only Sign and the sender's Sign set.
func (f *FrameV2) signed() bool {
	return m.GetUint16(f.data[f.dataEnd:f.dataEnd+frameV2SigLengthSize]) != 0
}

// seal encrypts the message of the frame in place, with the session cipher of
// its class: the message becomes crop's sealed message, whose additional data
// is everything before it, with the TTL and the flow control flags zeroed. It
// first sets what the additional data covers: the ack and receive rate of the
// class, and the length of the sealed message. If it fails, it leaves the
// frame as it was.
func (f *FrameV2) seal(enc *state.EncryptionSession, prio bool) error {
	if f.sealed {
		return errAlreadySealed
	}
	c, ack, recvRate, err := enc.Out(prio)
	if err != nil {
		return err
	}

	// Make room for what sealing adds: move the appendix.
	n := f.dataEnd - f.dataStart
	sealedSize := n + c.Overhead()
	if sealedSize > 0xFFFF {
		return fmt.Errorf("sealed message too big (%d bytes)", sealedSize)
	}
	newAppendixIndex := f.messageIndex + sealedSize
	appendix := len(f.data) - f.appendixIndex
	end := newAppendixIndex + appendix
	err = f.checkRoom(end)
	if err != nil {
		return err
	}
	var header [16]byte
	copy(header[:], f.data)
	oldEnd := len(f.data)
	f.data = f.pooledData(max(end, oldEnd))
	copy(f.data[newAppendixIndex:end], f.data[f.appendixIndex:oldEnd])
	f.data[3] = recvRate
	m.PutUint16(f.data[6:8], uint16(sealedSize)) //nolint:gosec // Checked above.
	m.PutUint64(f.data[8:16], ack)

	// Seal in place: the plaintext waits behind room for the sequence number.
	done := f.putFieldsIntoCryptoState()
	h := f.messageIndex
	sealed, _, err := c.Seal(f.data[:h], f.data[f.dataStart:f.dataEnd], f.data[:h])
	done()
	// Check that it sealed in place, or the frame would go out unencrypted.
	if err == nil && (len(sealed) != newAppendixIndex || &sealed[0] != &f.data[0]) {
		err = errors.New("message was not sealed in place")
	}
	if err != nil {
		// Restore the frame as it was.
		copy(f.data, header[:])
		copy(f.data[f.appendixIndex:], f.data[newAppendixIndex:end])
		f.data = f.data[:oldEnd]
		return fmt.Errorf("seal: %w", err)
	}

	f.data = f.data[:end]
	f.dataStart = f.messageIndex
	f.dataEnd = newAppendixIndex
	f.appendixIndex = newAppendixIndex
	f.sealed = true
	return nil
}

// open decrypts and authenticates the sealed message of the frame in place,
// with the session cipher of its class; see seal. Its plaintext then becomes
// the message data. The session rejects a replayed frame. A frame that fails
// to open is unusable, as its sealed message may be cleared: drop it.
func (f *FrameV2) open(enc *state.EncryptionSession, prio bool) error {
	if !f.sealed {
		return errNotSealed
	}

	h := f.messageIndex
	done := f.putFieldsIntoCryptoState()
	// Open into the sealed message, and never past it, so that the
	// appendix stays as it is.
	plaintext, err := enc.Open(prio, f.data[h+frameV2SeqSize:h+frameV2SeqSize:f.dataEnd], f.data[h:f.dataEnd], f.data[:h])
	done()
	if err != nil {
		return err
	}
	if len(plaintext) > 0 && &plaintext[0] != &f.data[h+frameV2SeqSize] {
		return errors.New("message was not opened in place")
	}

	f.dataStart = h + frameV2SeqSize
	f.dataEnd = f.dataStart + len(plaintext)
	f.sealed = false
	return nil
}

// checkRoom checks that the frame can grow to end, and keep the margin after
// it that links need.
func (f *FrameV2) checkRoom(end int) error {
	_, overhead := f.builder.FrameMargins()
	if f.psDataOffset+end+overhead > len(f.pooledSlice) {
		return fmt.Errorf("no room to authenticate frame: needs %d bytes, has %d", f.psDataOffset+end+overhead, len(f.pooledSlice))
	}
	return nil
}

// makeRoom makes room for the frame's data up to end, with the builder's
// overhead after it: when its pooled slice is too short, it moves the frame
// into a larger one, and returns the other to the pool.
func (f *FrameV2) makeRoom(end int) error {
	if f.checkRoom(end) == nil {
		return nil
	}
	if f.builder == nil {
		return errors.New("frame has no builder")
	}
	_, overhead := f.builder.FrameMargins()
	ps := f.builder.GetPooledSlice(f.psDataOffset + end + overhead)
	if ps == nil {
		return errors.New("frame too big for slice")
	}
	size := len(f.data)
	copy(ps, f.pooledSlice[:f.psDataOffset+size])
	f.builder.ReturnPooledSlice(f.pooledSlice)
	f.pooledSlice = ps
	f.data = ps[f.psDataOffset : f.psDataOffset+size]
	return nil
}

// pooledData returns the frame's data grown to end, within its pooled slice,
// where checkRoom checked the room: the data itself may end earlier, as a
// parsed frame's ends with the link frame that carried it.
func (f *FrameV2) pooledData(end int) []byte {
	return f.pooledSlice[f.psDataOffset : f.psDataOffset+end]
}

// putFieldsIntoCryptoState zeroes the fields that switch hops change, for
// authentication, and returns a function that restores them.
func (f *FrameV2) putFieldsIntoCryptoState() (done func()) {
	// Save current values.
	ttl := f.data[1]
	flowC := f.data[2]
	// Set values to zero for cryptographic operations.
	f.data[1] = 0
	f.data[2] = 0
	// Return done function to set data back to what it was.
	return func() {
		f.data[1] = ttl
		f.data[2] = flowC
	}
}
