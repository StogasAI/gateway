package inputfiles

import "encoding/binary"

// audioLength reads how long inline audio plays from the decoded bytes that pass through it, so
// that a hold counts the audio's own length. It decodes no audio: a WAV file states its sample
// rate and sample size, and an MP3 file is a row of frames that each state their own size and
// length. Every figure is an upper bound for any decoder, and a file that gives none stays
// uncounted: another container, a WAV codec that is no plain sample format, and an MP3 file
// whose frames change their format, state no bit rate, or leave more room than a small tag takes.
type audioLength struct {
	// rawRate is the sample rate that the request states for raw PCM, or 0.
	rawRate int

	total  int64
	state  audioState
	skip   int64
	buffer [wavFormatBytes]byte
	filled int
	want   int

	// perSecond is the least bytes that a second of a WAV file holds.
	perSecond int64

	frames int64
	frame  mp3Frame
	// other counts the bytes of an MP3 file that are no frame: tags before the first frame and
	// everything from the first bytes that are no frame header.
	other int64
}

type audioState uint8

const (
	audioStart audioState = iota
	audioRIFF
	audioWAVChunk
	audioWAVFormat
	audioWAVKnown
	audioMP3Tag
	audioMP3Frame
	audioMP3Rest
	audioUnknown
)

const (
	// A fmt chunk's first 26 bytes hold every field that decides a sample's size, with the
	// codec of the extensible form.
	wavFormatBytes = 26
	// An MP3 file's other bytes are tags, such as the 128 bytes of ID3v1. A decoder that looks
	// for frames in them finds at most one for each 13 bytes, a header with the least side
	// information, of at most 1,152 samples at 8,000 a second, so they count at 90 bytes a
	// second. A file with more of them than a text tag takes, such as one with a cover picture,
	// stays uncounted.
	mp3OtherBytes          = 4096
	mp3OtherBytesPerSecond = 90
)

type mp3Frame struct {
	samples, rate, bytes int
	// format is the header's version, layer and sample rate, which every frame of a file shares.
	format uint32
}

// MPEG audio bit rates in kbit/s by version and layer, for the header's indexes 1 to 14.
var mp3BitRates = [5][14]int{
	{32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448}, // MPEG-1 Layer I
	{32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384},    // MPEG-1 Layer II
	{32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320},     // MPEG-1 Layer III
	{32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256},    // MPEG-2 and 2.5 Layer I
	{8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160},         // MPEG-2 and 2.5 Layers II and III
}

// MPEG audio sample rates by the header's version: 2.5, reserved, 2 and 1.
var mp3SampleRates = [4][3]int{{11025, 12000, 8000}, {}, {22050, 24000, 16000}, {44100, 48000, 32000}}

// parseMP3Frame reads a frame header. A header that states no bit rate ("free format") is none
// here, because only the next header would give the frame's size.
func parseMP3Frame(header []byte) (mp3Frame, bool) {
	value := binary.BigEndian.Uint32(header)
	version, layer := int(value>>19&3), int(value>>17&3)
	bitRate, sampleRate, padding := int(value>>12&15), int(value>>10&3), int(value>>9&1)
	if value>>21 != 0x7ff || version == 1 || layer == 0 || bitRate == 0 || bitRate == 15 || sampleRate == 3 {
		return mp3Frame{}, false
	}
	frame := mp3Frame{rate: mp3SampleRates[version][sampleRate], format: value & 0xfffe0c00}
	first := version == 3
	switch layer {
	case 3: // Layer I
		table := 3
		if first {
			table = 0
		}
		frame.samples = 384
		frame.bytes = (12*mp3BitRates[table][bitRate-1]*1000/frame.rate + padding) * 4
	case 2: // Layer II
		table := 4
		if first {
			table = 1
		}
		frame.samples = 1152
		frame.bytes = 144*mp3BitRates[table][bitRate-1]*1000/frame.rate + padding
	default: // Layer III
		table := 4
		frame.samples = 576
		if first {
			table, frame.samples = 2, 1152
		}
		frame.bytes = frame.samples/8*mp3BitRates[table][bitRate-1]*1000/frame.rate + padding
	}
	return frame, true
}

func (a *audioLength) Write(p []byte) (int, error) {
	written := len(p)
	a.total += int64(written)
	for len(p) > 0 {
		if a.skip > 0 {
			n := min(a.skip, int64(len(p)))
			a.skip -= n
			p = p[n:]
			continue
		}
		switch a.state {
		case audioWAVKnown, audioUnknown:
			return written, nil
		case audioMP3Rest:
			a.other += int64(len(p))
			return written, nil
		}
		if a.want == 0 {
			a.want = a.wants()
		}
		n := copy(a.buffer[a.filled:a.want], p)
		a.filled += n
		p = p[n:]
		if a.filled == a.want {
			part := a.buffer[:a.filled]
			a.filled, a.want = 0, 0
			a.read(part)
		}
	}
	return written, nil
}

// wants is how many bytes the file's next part takes to read.
func (a *audioLength) wants() int {
	switch a.state {
	case audioRIFF, audioWAVChunk:
		return 8
	case audioMP3Tag:
		return 6
	default:
		return 4
	}
}

func (a *audioLength) read(part []byte) {
	switch a.state {
	case audioStart:
		if string(part) == "RIFF" {
			a.state = audioRIFF
			return
		}
		a.mp3(part)
	case audioRIFF:
		a.state = audioUnknown
		if string(part[4:]) == "WAVE" {
			a.state = audioWAVChunk
		}
	case audioWAVChunk:
		size := int64(binary.LittleEndian.Uint32(part[4:]))
		switch id := string(part[:4]); {
		// Samples before their format, or a format without its fields.
		case id == "data", id == "fmt " && size < 16:
			a.state = audioUnknown
		case id == "fmt ":
			a.state = audioWAVFormat
			a.want = int(min(size, wavFormatBytes))
		default:
			a.skip = size + size&1
		}
	case audioWAVFormat:
		a.wav(part)
	case audioMP3Tag:
		// An ID3v2 tag states its size in four bytes of seven bits each, and a footer repeats
		// its header.
		size := int64(part[2]&0x7f)<<21 | int64(part[3]&0x7f)<<14 | int64(part[4]&0x7f)<<7 | int64(part[5]&0x7f)
		if part[1]&0x10 != 0 {
			size += 10
		}
		a.other += 10 + size
		a.skip = size
		a.state = audioStart
	case audioMP3Frame:
		a.mp3(part)
	}
}

func (a *audioLength) mp3(header []byte) {
	frame, ok := parseMP3Frame(header)
	switch {
	case ok && (a.frames == 0 || frame.format == a.frame.format):
		a.state = audioMP3Frame
		a.frame = frame
		a.frames++
		a.skip = int64(frame.bytes - 4)
	case ok:
		a.state = audioUnknown
	case a.frames == 0 && string(header[:3]) == "ID3":
		a.state = audioMP3Tag
	case a.frames == 0:
		a.state = audioUnknown
	default:
		a.state = audioMP3Rest
		a.other += 4
	}
}

func (a *audioLength) wav(format []byte) {
	a.state = audioUnknown
	codec := binary.LittleEndian.Uint16(format)
	channels := int64(binary.LittleEndian.Uint16(format[2:]))
	rate := int64(binary.LittleEndian.Uint32(format[4:]))
	bits := int64(binary.LittleEndian.Uint16(format[14:]))
	if codec == 0xfffe {
		if len(format) < wavFormatBytes {
			return
		}
		codec = binary.LittleEndian.Uint16(format[24:])
	}
	switch codec {
	case 1, 3: // Integer and floating-point samples.
	case 6, 7: // A-law and mu-law hold a sample in a byte.
		bits = 8
	default:
		return
	}
	if channels == 0 || rate == 0 || bits == 0 {
		return
	}
	a.perSecond = rate * channels * ((bits + 7) / 8)
	a.state = audioWAVKnown
}

// seconds is the longest that the audio plays, in whole seconds, and whether the bytes state it.
func (a *audioLength) seconds() (int, bool) {
	var seconds int64
	switch a.state {
	case audioWAVKnown:
		seconds = (a.total + a.perSecond - 1) / a.perSecond
	case audioMP3Frame, audioMP3Rest:
		// The bytes of a header that the file's end cuts are no frame.
		if other := a.other + int64(a.filled); other <= mp3OtherBytes {
			rate := int64(a.frame.rate)
			seconds = (a.frames*int64(a.frame.samples)+rate-1)/rate + (other+mp3OtherBytesPerSecond-1)/mp3OtherBytesPerSecond
		}
	}
	// Raw samples hold at least a byte each, whatever the bytes look like.
	if rate := int64(a.rawRate); rate > 0 {
		seconds = max(seconds, (a.total+rate-1)/rate)
	}
	return int(min(seconds, 1<<31-1)), seconds > 0
}
