// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"strings"
)

//go:generate protoc --plugin=protoc-gen-go=../../../scripts/protoc/protoc-gen-go --plugin=protoc-gen-go-vtproto=../../../scripts/protoc/protoc-gen-go-vtproto --proto_path=. --go_out=. --go_opt=paths=source_relative --go-vtproto_out=. --go-vtproto_opt=paths=source_relative --go-vtproto_opt=features=marshal+unmarshal+size resources.proto

// NotReadyError indicates the results are not ready to be processed further
type NotReadyError struct{}

func (n NotReadyError) Error() string {
	return "NotReadyError"
}

type NotFoundError struct {
	Resource string
	ID       string
}

func (n NotFoundError) Error() string {
	return n.Resource + " '" + n.ID + "' not found"
}

// RegistrationDocsURL explains how to register a client with Mondoo Platform.
const RegistrationDocsURL = "https://mondoo.com/docs/cnspec/install/registration"

// MissingUpstreamError is returned by resources that need Mondoo Platform, such
// as vulnerability data, when the client is not registered.
type MissingUpstreamError struct{}

func (m MissingUpstreamError) Error() string {
	return missingUpstreamMessage
}

const missingUpstreamMessage = `To use this resource, you must authenticate with Mondoo Platform.
To learn how, read:
` + RegistrationDocsURL

// IsMissingUpstreamError reports whether err is a MissingUpstreamError. A
// provider's error reaches the client as its message only, so the message is
// matched as well as the type, the way plugin.IsUnsupportedProviderError does.
func IsMissingUpstreamError(err error) bool {
	if err == nil {
		return false
	}
	var m MissingUpstreamError
	if errors.As(err, &m) {
		return true
	}
	msg := strings.TrimSpace(err.Error())
	return msg == missingUpstreamMessage || strings.HasSuffix(msg, ": "+missingUpstreamMessage)
}
