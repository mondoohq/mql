// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package scp

import (
	"bytes"
	"errors"
	"io"
	"os"
)

// FileOpen copies a regular file into a buffer. Fs.Open handles directories
// and the paths scp cannot copy.
// TODO: not suited for large files, we should offload those into a temp directory
func FileOpen(scpClient receiver, path string) (*File, error) {
	// download file
	var buf bytes.Buffer
	_, err := scpClient.Receive(path, &buf)
	if err != nil {
		return nil, err
	}
	return newFile(scpClient, path, buf.Bytes()), nil
}

func newFile(scpClient receiver, path string, data []byte) *File {
	return &File{
		buf:       bytes.NewBuffer(data),
		path:      path,
		scpClient: scpClient,
	}
}

type File struct {
	buf       *bytes.Buffer
	path      string
	scpClient receiver
	// info is set for a file read without scp, which scp cannot stat either
	info os.FileInfo
}

func (f *File) Close() error {
	return nil
}

func (f *File) Name() string {
	return f.path
}

func (f *File) Stat() (os.FileInfo, error) {
	if f.info != nil {
		return f.info, nil
	}
	return f.scpClient.Receive(f.path, io.Discard)
}

func (f *File) Sync() error {
	return nil
}

func (f *File) Truncate(size int64) error {
	return nil
}

func (f *File) Read(b []byte) (n int, err error) {
	return f.buf.Read(b)
}

func (f *File) ReadAt(b []byte, off int64) (n int, err error) {
	return 0, errors.New("not implemented")
}

func (f *File) Readdir(count int) (res []os.FileInfo, err error) {
	return nil, errors.New("not implemented")
}

func (f *File) Readdirnames(n int) (names []string, err error) {
	return nil, errors.New("not implemented")
}

func (f *File) Seek(offset int64, whence int) (int64, error) {
	return 0, errors.New("not implemented")
}

func (f *File) Write(b []byte) (n int, err error) {
	return f.buf.Write(b)
}

func (f *File) WriteAt(b []byte, off int64) (n int, err error) {
	return 0, errors.New("not implemented")
}

func (f *File) WriteString(s string) (ret int, err error) {
	return f.buf.WriteString(s)
}
