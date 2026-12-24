//go:build linux

// Package hid makes the security key that browsers see: a USB device that isn't there, through the kernel's /dev/uhid.
package hid

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
)

// From linux/uhid.h.
const (
	uhidDestroy = 1
	uhidClose   = 5
	uhidOutput  = 6
	uhidCreate2 = 11
	uhidInput2  = 12

	dataMax   = 4096
	eventSize = 4 + 128 + 64 + 64 + 2 + 2 + 4 + 4 + 4 + 4 + dataMax // the largest: create2
	busUSB    = 3
	report    = 64
)

// The numbers for tests at pid.codes: this needs one of its own before others use it.
const vendor, product = 0x1209, 0x0001

// descriptor says it's a FIDO security key, with reports of 64 bytes both ways. udev goes by that to let whoever sits at the
// computer use it.
var descriptor = []byte{
	0x06, 0xd0, 0xf1, 0x09, 0x01, 0xa1, 0x01,
	0x09, 0x20, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40, 0x81, 0x02,
	0x09, 0x21, 0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x40, 0x91, 0x02,
	0xc0,
}

// Device is the key, as long as it's open.
type Device struct{ f *os.File }

func Open(name string) (*Device, error) {
	f, err := os.OpenFile("/dev/uhid", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	d := &Device{f}
	if err := d.write(created(name)); err != nil {
		f.Close()
		return nil, fmt.Errorf("making the device: %w", err)
	}
	return d, nil
}

func created(name string) []byte {
	var b bytes.Buffer
	fixed := func(s string, n int) { p := make([]byte, n); copy(p[:n-1], s); b.Write(p) }
	number := func(v any) { _ = binary.Write(&b, binary.NativeEndian, v) }
	number(uint32(uhidCreate2))
	fixed(name, 128)
	fixed("fingerkey", 64)
	fixed("fingerkey", 64)
	number(uint16(len(descriptor)))
	number(uint16(busUSB))
	number([]uint32{vendor, product, 1, 0})
	b.Write(descriptor)
	return b.Bytes()
}

// write sends one event. The kernel takes a shorter one as if the rest were zeros.
func (d *Device) write(event []byte) error {
	_, err := d.f.Write(event)
	return err
}

// ReadReport waits for what a program sends to the key. It gives nothing when the last program that had the key open is gone.
func (d *Device) ReadReport() ([]byte, error) {
	b := make([]byte, eventSize)
	for {
		n, err := d.f.Read(b)
		if err != nil {
			return nil, err
		}
		if n < 4 {
			return nil, errors.New("half an event")
		}
		if binary.NativeEndian.Uint32(b) == uhidClose {
			return nil, nil
		}
		if data := output(b[:n]); data != nil {
			return data, nil
		}
	}
}

// output is the report in an event, or nothing if it's about something else.
func output(event []byte) []byte {
	if len(event) < 4+dataMax+3 || binary.NativeEndian.Uint32(event) != uhidOutput {
		return nil
	}
	size := int(binary.NativeEndian.Uint16(event[4+dataMax:]))
	if size == report+1 { // with the number of the report in front, which is 0
		return bytes.Clone(event[5 : 5+report])
	}
	if size == report {
		return bytes.Clone(event[4 : 4+report])
	}
	return nil
}

// WriteReport sends an answer.
func (d *Device) WriteReport(data []byte) error {
	event := binary.NativeEndian.AppendUint32(nil, uhidInput2)
	event = binary.NativeEndian.AppendUint16(event, uint16(len(data)))
	return d.write(append(event, data...))
}

func (d *Device) Close() error {
	_ = d.write(binary.NativeEndian.AppendUint32(nil, uhidDestroy))
	return d.f.Close()
}
