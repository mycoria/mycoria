package frame

import (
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
			// so that the next frame to the router sets up new ones. Every Seal
			// error after which a crop session cipher seals nothing more
			// matches crop.ErrNewKeyNeeded, except crop.ErrBurned: a session
			// burns its keys as it drops them. Its other errors concern the
			// one frame.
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
// the session's keys; see state.EncryptionSession.OpenAcked. So it does when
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
		ackBehind, err := f.open(enc, prio)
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
		if ackBehind {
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
// signature length, with the TTL and the flow control flags zeroed, as switch
// hops change them. It then sets the signature length and the signature, and
// moves the frame into a larger pooled slice when the signature takes more
// room than the frame reserved. The signature does not cover its length, so
// that keys whose signatures vary in length, such as those of
// ML-DSA-87+ECDSA-P521 identities, sign frames too: Verify passes the
// signature that the length marks to the key pair, which rejects one that it
// does not end, as a length that moves bytes between the signature and the
// appendix makes it. It fails for a frame that is not of a signed message
// type, or signed already, and for a signed frame over MaxFrameSize, and
// leaves the frame as it was.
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
	kp, err := frameKeyPair(key)
	if err != nil {
		return err
	}

	// crop.KeyPair.Sign(data) (sig, error) signs the bytes as they are, with
	// the frames' signature context of kp, and fails with ErrNoPrivateKey
	// for a public key. Signatures of post-quantum key pairs are randomized,
	// and those of ML-DSA-87+ECDSA-P521 vary in length, so the length is
	// checked, not assumed.
	done := f.putFieldsIntoCryptoState()
	sig, err := kp.Sign(f.data[:f.dataEnd])
	done()
	switch {
	case err != nil:
		return err
	case len(sig) == 0 || len(sig) > 0xFFFF:
		// A zero length marks an unsigned frame.
		return fmt.Errorf("signature of %d bytes does not fit the signature length", len(sig))
	}

	// Make room for the signature after its length: move the appendix.
	sigIndex := f.dataEnd + frameV2SigLengthSize
	appendix := len(f.data) - f.appendixIndex
	end := sigIndex + len(sig) + appendix
	if end > MaxFrameSize {
		return fmt.Errorf("signed frame of %d bytes exceeds %d", end, MaxFrameSize)
	}
	err = f.makeRoom(end)
	if err != nil {
		return err
	}
	f.data = f.pooledData(end)
	copy(f.data[sigIndex+len(sig):], f.data[f.appendixIndex:f.appendixIndex+appendix])
	m.PutUint16(f.data[f.dataEnd:sigIndex], uint16(len(sig))) //nolint:gosec // Checked above.
	copy(f.data[sigIndex:], sig)
	f.appendixIndex = sigIndex + len(sig)
	return nil
}

// Verify verifies the signature of the frame with the public key, which has
// no signature options; see Sign. It rejects an ECDSA signature with a high
// s, which anyone can make from a valid one. It checks nothing of the key
// itself: pass the key of a verified address, see m.PublicAddress.VerifiedKey.
// It fails for a nil key.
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

	// crop.KeyPair.Verify(data, sig) error checks the signature, and fails
	// with ErrSignatureInvalid. That the public key is valid, and none that
	// crop knows anyone can forge signatures for, crop.LoadKeyPair checked as
	// m.loadPublicKey loaded it; Verify checks it again only for an Ed25519
	// key made without loading. Verify checks neither the key's type nor
	// whose key it is: the caller passes a verified address's key. Parsing
	// checked that the signature that the length marks lies within the frame.
	sigIndex := f.dataEnd + frameV2SigLengthSize
	done := f.putFieldsIntoCryptoState()
	err = kp.Verify(f.data[:f.dataEnd], f.data[sigIndex:f.appendixIndex])
	done()
	if err != nil {
		return fmt.Errorf("%w: %w", ErrVerificationFailed, err)
	}
	return nil
}

// frameKeyPair returns the key pair that signs or verifies frames with the
// frames' signature context, and requires signatures in low-s form, as crop
// signs them, so that a frame has no second valid signature of that kind.
func frameKeyPair(key crop.KeyPair) (crop.KeyPair, error) {
	// crop.WithSignatureOptions(kp, opts) (KeyPair, error) returns a key pair
	// that shares the keys of kp and copies the context. It fails with
	// ErrUnsupported for a key pair that has options already, which is why
	// routers keep theirs without (see m.Address.KeyPair), and with ErrBurned
	// after Burn. Under GODEBUG=fips140=only, Ed25519 refuses a context, so
	// ClassicV1 identities cannot sign frames there.
	signer, err := crop.WithSignatureOptions(key, crop.SignatureOptions{
		Context:     []byte(signatureContext),
		RequireLowS: true,
	})
	if err != nil {
		return nil, fmt.Errorf("set signature options: %w", err)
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
// the message data. The session rejects a replayed frame, and records the
// frame's ack: open returns whether it lags; see
// state.EncryptionSession.OpenAcked. A frame that fails to open is unusable,
// as its sealed message may be cleared: drop it.
func (f *FrameV2) open(enc *state.EncryptionSession, prio bool) (ackBehind bool, err error) {
	if !f.sealed {
		return false, errNotSealed
	}

	h := f.messageIndex
	done := f.putFieldsIntoCryptoState()
	// Open into the sealed message, and never past it, so that the
	// appendix stays as it is.
	plaintext, ackBehind, err := enc.OpenAcked(prio, f.data[h+frameV2SeqSize:h+frameV2SeqSize:f.dataEnd], f.data[h:f.dataEnd], f.data[:h], f.Ack(), f.RecvRate())
	done()
	if err != nil {
		return false, err
	}
	if len(plaintext) > 0 && &plaintext[0] != &f.data[h+frameV2SeqSize] {
		return false, errors.New("message was not opened in place")
	}

	f.dataStart = h + frameV2SeqSize
	f.dataEnd = f.dataStart + len(plaintext)
	f.sealed = false
	return ackBehind, nil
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
