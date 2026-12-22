// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package client

// Specifications
// https://web.archive.org/web/20210423164216/https://www.intel.com/content/www/us/en/servers/ipmi/ipmi-technical-resources.html
//
// Commonly used commands
// https://web.archive.org/web/20241130020608/https://www.thomas-krenn.com/de/tkmag/wp-content/uploads/2017/08/ipmitool-cheat-sheet-v1.0.pdf
// https://web.archive.org/web/20191106135326/https://community.pivotal.io/s/article/How-to-work-on-IPMI-and-IPMITOOL

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"

	ipmiTransport "github.com/vmware/goipmi"
)

// Connection properties for a Client
type Connection struct {
	Path      string
	Hostname  string
	Port      int32
	Username  string
	Password  string
	Interface string
}

type IpmiClient struct {
	*Connection
	*ipmiTransport.Client

	// sendLock serializes the requests of a session. The transport reads the
	// next packet that arrives as the answer to the request it just sent, so
	// two requests in flight would swap their answers.
	sendLock sync.Mutex
	// stale is set when a request timed out. Its answer may still arrive, and
	// the transport would take it for the answer to the next request, so the
	// session is replaced before anything else is sent.
	stale bool
}

// NewIpmiClient is a high-level api to access the data of a Ipmi instance
func NewIpmiClient(c *Connection) (*IpmiClient, error) {
	if c == nil {
		return nil, errors.New("no connection details provided")
	}

	p, err := newTransport(c)
	if err != nil {
		return nil, err
	}

	return &IpmiClient{
		Connection: c,
		Client:     p,
	}, nil
}

func newTransport(c *Connection) (*ipmiTransport.Client, error) {
	return ipmiTransport.NewClient(&ipmiTransport.Connection{
		Hostname:  c.Hostname,
		Path:      c.Path,
		Port:      int(c.Port),
		Username:  c.Username,
		Password:  c.Password,
		Interface: c.Interface,
	})
}

// Send sends a request and decodes the answer into res. IPMI runs over UDP, so
// a request or its answer can get lost: a request that times out is repeated
// once, in a new session.
func (c *IpmiClient) Send(req *ipmiTransport.Request, res ipmiTransport.Response) error {
	c.sendLock.Lock()
	defer c.sendLock.Unlock()

	var err error
	for range 2 {
		if c.stale {
			if reopenErr := c.reopen(); reopenErr != nil {
				return fmt.Errorf("ipmi: could not reopen the session after a timeout: %w", reopenErr)
			}
		}
		err = c.Client.Send(req, res)
		if !isTimeout(err) {
			return err
		}
		c.stale = true
	}
	return err
}

// reopen replaces the session with a new one on a new socket, which the late
// answers to the old one cannot reach. It must be called with sendLock held.
func (c *IpmiClient) reopen() error {
	next, err := newTransport(c.Connection)
	if err != nil {
		return err
	}
	if err := next.Open(); err != nil {
		_ = next.Close()
		return err
	}

	// Closing waits for an answer from a controller that just failed to give
	// one, so it must not hold up the retry.
	old := c.Client
	go func() { _ = old.Close() }()

	c.Client = next
	c.stale = false
	return nil
}

// Close ends the session. A controller only holds a few sessions at a time, so
// one that is left open can lock out the next login until it expires.
func (c *IpmiClient) Close() error {
	c.sendLock.Lock()
	defer c.sendLock.Unlock()
	return c.Client.Close()
}

func isTimeout(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// 20.1 - Get Device IDCommand
type deviceIDResp struct {
	DeviceID                uint8
	DeviceRevision          uint8
	FirmwareRevision1       uint8 // Major Firmware Revision, binary encoded
	FirmwareRevision2       uint8 // Minor Firmware Revision. BCD encoded.
	IPMIVersion             uint8
	AdditionalDeviceSupport uint8
	ManufacturerID1         uint16 // the number is 20 bit
	ManufacturerID2         uint8
	ProductID               uint16
}

type DeviceID struct {
	DeviceID                int64                   `json:"deviceID"`
	DeviceRevision          int64                   `json:"deviceRevision"`
	ProvidesDeviceSDRs      bool                    `json:"providesDeviceSDRs"`
	DeviceAvailable         bool                    `json:"deviceAvailable"`
	FirmwareRevision        string                  `json:"firmwareRevision"`
	IpmiVersion             string                  `json:"ipmiVersion"`
	ManufacturerID          int64                   `json:"manufacturerID"`
	ManufacturerName        string                  `json:"manufacturerName"`
	ProductID               int64                   `json:"productID"`
	ProductName             string                  `json:"productName"`
	AdditionalDeviceSupport AdditionalDeviceSupport `json:"additionalDeviceSupport"`
}

type AdditionalDeviceSupport struct {
	SensorDevice        bool `json:"sensorDevice"`
	SDRRepositoryDevice bool `json:"sdrRepositoryDevice"`
	SELDevice           bool `json:"selDevice"`
	FRUInventoryDevice  bool `json:"fruInventoryDevice"`
	IPMBEventReceiver   bool `json:"ipmbEventReciever"`
	IPMBEventGenerator  bool `json:"ipmbEventGenerator"`
	Bridge              bool `json:"bridge"`
	ChassisDevice       bool `json:"chassisDevice"`
}

const (
	SensorDevice        uint8 = 0x1
	SDRRepositoryDevice uint8 = 0x2
	SELDevice           uint8 = 0x4
	FRUInventoryDevice  uint8 = 0x8
	IPMBEventReceiver   uint8 = 0x10
	IPMBEventGenerator  uint8 = 0x20
	Bridge              uint8 = 0x40
	ChassisDevice       uint8 = 0x80
)

// DeviceID get the Device ID of the BMC
func (c *IpmiClient) DeviceID() (*DeviceID, error) {
	data, err := c.sendRaw(ipmiTransport.NetworkFunctionApp, ipmiTransport.CommandGetDeviceID, []byte{})
	if err != nil {
		return nil, err
	}
	res, err := decodeDeviceID(data)
	if err != nil {
		return nil, err
	}

	manufactor := decodeManufacturerID(res.ManufacturerID1, res.ManufacturerID2)
	product := OemProductID(res.ProductID)

	return &DeviceID{
		DeviceID:           int64(res.DeviceID),
		DeviceRevision:     int64(res.DeviceRevision & 0x0F), // §20.1: revision is the low 4 bits
		ProvidesDeviceSDRs: res.DeviceRevision&0x80 != 0,
		DeviceAvailable:    res.FirmwareRevision1&0x80 == 0, // 0 - normal operation, 1 - firmware
		FirmwareRevision:   decodeFirmwareRevision(res.FirmwareRevision1, res.FirmwareRevision2),
		IpmiVersion:        decodeIPMIVersion(res.IPMIVersion),
		ManufacturerID:     int64(manufactor),
		ManufacturerName:   manufactor.String(),
		ProductID:          int64(product),
		ProductName:        product.String(),
		AdditionalDeviceSupport: AdditionalDeviceSupport{
			SensorDevice:        res.AdditionalDeviceSupport&SensorDevice != 0,
			SDRRepositoryDevice: res.AdditionalDeviceSupport&SDRRepositoryDevice != 0,
			SELDevice:           res.AdditionalDeviceSupport&SELDevice != 0,
			FRUInventoryDevice:  res.AdditionalDeviceSupport&FRUInventoryDevice != 0,
			IPMBEventReceiver:   res.AdditionalDeviceSupport&IPMBEventReceiver != 0,
			IPMBEventGenerator:  res.AdditionalDeviceSupport&IPMBEventGenerator != 0,
			Bridge:              res.AdditionalDeviceSupport&Bridge != 0,
			ChassisDevice:       res.AdditionalDeviceSupport&ChassisDevice != 0,
		},
	}, nil
}

// chassisStatusRequest per section 28.2
type chassisStatusRequest struct{}

// chassisStatusResponse per section 28.2
type chassisStatusResponse struct {
	ipmiTransport.CompletionCode
	PowerState     uint8
	LastPowerEvent uint8
	State          uint8
	// FrontControlPanel uint8
}

type ChassisStatus struct {
	SystemPower        bool                  `json:"systemPower"`
	PowerOverload      bool                  `json:"powerOverload"`
	PowerInterlock     bool                  `json:"powerInterlock"`
	MainPowerFault     bool                  `json:"mainPowerFault"`
	PowerControlFault  bool                  `json:"powerControlFault"`
	PowerRestorePolicy string                `json:"powerRestorePolicy"`
	LastPowerEvent     ChassisLastPowerEvent `json:"lastPowerEvent"`
	ChassisIntrusion   bool                  `json:"chassisIntrusion"`
	FrontPanelLockout  bool                  `json:"frontPanelLockout"`
	DriveFault         bool                  `json:"driveFault"`
	CoolingFanFault    bool                  `json:"coolingFanFault"`
}

type ChassisLastPowerEvent struct {
	AcFailed  bool `json:"ac-failed"`
	Overload  bool `json:"overload"`
	Interlock bool `json:"interlock"`
	Fault     bool `json:"fault"`
	Command   bool `json:"command"`
}

// ChassisStatus - 28.2 Get Chassis Status Command
func (c *IpmiClient) ChassisStatus() (*ChassisStatus, error) {
	req := &ipmiTransport.Request{
		ipmiTransport.NetworkFunctionChassis,
		ipmiTransport.CommandChassisStatus,
		&chassisStatusRequest{},
	}

	res := &chassisStatusResponse{}
	err := c.Send(req, res)
	if err != nil {
		return nil, err
	}

	return &ChassisStatus{
		SystemPower:        res.PowerState&0x1 != 0,
		PowerOverload:      res.PowerState&0x2 != 0,
		PowerInterlock:     res.PowerState&0x4 != 0,
		MainPowerFault:     res.PowerState&0x8 != 0,
		PowerControlFault:  res.PowerState&0x10 != 0,
		PowerRestorePolicy: decodePowerRestorePolicy(res.PowerState),
		LastPowerEvent:     decodeLastPowerEvent(res.LastPowerEvent),
		ChassisIntrusion:   res.State&0x1 != 0,
		FrontPanelLockout:  res.State&0x2 != 0,
		DriveFault:         res.State&0x4 != 0,
		CoolingFanFault:    res.State&0x8 != 0,
	}, nil
}

type ChassisSystemBootOptions struct {
	ParameterVersion       int64                         `json:"parameterVersion"`
	ParameterValidUnlocked bool                          `json:"parameterValidUnlocked"`
	BootFlags              ChassisSystemBootOptionsFlags `json:"bootFlags"`
}

type ChassisSystemBootOptionsFlags struct {
	BootFlagsValid         bool   `json:"biosFlagsValid"`
	ApplyToNextBootOnly    bool   `json:"applyToNextBootOnly"`
	LegacyBootType         bool   `json:"legacyBootType"`
	BootDeviceSelector     string `json:"bootDeviceSelector"`
	CmosClear              bool   `json:"cmosClear"`
	LockKeyboard           bool   `json:"lockKeyboard"`
	ScreenBlank            bool   `json:"screenBlank"`
	LockOutResetButton     bool   `json:"lockOutResetButton"`
	LockOutPowerButton     bool   `json:"lockOutPowerButton"`
	LockOutSleepButton     bool   `json:"lockOutSleepButton"`
	UserPasswordBypass     bool   `json:"userPasswordBypass"`
	ForceProgressEventTrap bool   `json:"forceProgressEventTrap"`
	BIOSVerbosity          string `json:"biosVerbosity"`
	ConsoleRedirection     string `json:"consoleRedirection"`
	BIOSMuxControlOverride string `json:"biosMuxControlOverride"`
	BIOSSharedModeOverride bool   `json:"biosSharedModeOverride"`
}

// ChassisStatus - 28.13 Get System Boot Options Command
func (c *IpmiClient) ChassisSystemBootOptions() (*ChassisSystemBootOptions, error) {
	req := &ipmiTransport.Request{
		ipmiTransport.NetworkFunctionChassis,
		ipmiTransport.CommandGetSystemBootOptions,
		&ipmiTransport.SystemBootOptionsRequest{
			Param: ipmiTransport.BootParamBootFlags,
		},
	}

	res := &ipmiTransport.SystemBootOptionsResponse{}
	err := c.Send(req, res)
	if err != nil {
		return nil, err
	}
	// The boot-flags parameter carries 5 data bytes (§28.13). The transport
	// does not enforce that length on the response, so a BMC that returns a
	// success completion code with a short payload would otherwise panic the
	// index accesses below (and BootDeviceSelector, which reads Data[1]).
	if len(res.Data) < 5 {
		return nil, fmt.Errorf("ipmi: short boot options response, expected 5 data bytes, got %d", len(res.Data))
	}
	return &ChassisSystemBootOptions{
		ParameterVersion:       int64(res.Version),
		ParameterValidUnlocked: res.Param&0x80 == 0,
		BootFlags: ChassisSystemBootOptionsFlags{
			BootFlagsValid:         res.Data[0]&0x80 != 0,
			ApplyToNextBootOnly:    res.Data[0]&0x40 == 0,
			LegacyBootType:         res.Data[0]&0x20 == 0,
			BootDeviceSelector:     res.BootDeviceSelector().String(),
			CmosClear:              res.Data[1]&0x80 != 0,
			LockKeyboard:           res.Data[1]&0x40 != 0,
			ScreenBlank:            res.Data[1]&0x2 != 0,
			LockOutResetButton:     res.Data[1]&0x1 != 0,
			ConsoleRedirection:     decodeConsoleRedirection(res.Data[2]),
			LockOutSleepButton:     res.Data[2]&0x4 != 0,
			UserPasswordBypass:     res.Data[2]&0x8 != 0,
			ForceProgressEventTrap: res.Data[2]&0x10 != 0,
			BIOSVerbosity:          decodeBIOSVerbosity(res.Data[2]),
			LockOutPowerButton:     res.Data[2]&0x80 != 0,
			BIOSMuxControlOverride: decodeBIOSMuxControlOverride(res.Data[3]),
			BIOSSharedModeOverride: res.Data[3]&0x8 != 0,
		},
	}, nil
}

const CommandGetUUID = ipmiTransport.Command(0x37)

type DeviceGUID struct {
	GUID string
}

// guidLength is the size of the system GUID (section 20.8).
const guidLength = 16

// DeviceGUID returns the GUID of the controller, as the hex digits of its 16
// bytes in the order the controller sends them. Vendors disagree on the byte
// order, so it is not rendered as a UUID.
func (c *IpmiClient) DeviceGUID() (*DeviceGUID, error) {
	data, err := c.sendRaw(ipmiTransport.NetworkFunctionApp, CommandGetUUID, []byte{})
	if err != nil {
		return nil, err
	}
	if len(data) < guidLength {
		return nil, fmt.Errorf("ipmi: short system GUID response, expected at least %d bytes, got %d", guidLength, len(data))
	}
	return &DeviceGUID{GUID: fmt.Sprintf("%X", data[:guidLength])}, nil
}

// IsSet reports whether the GUID identifies the controller. One that was never
// programmed reads as all zeros or all ones, on every server of its kind.
func (g *DeviceGUID) IsSet() bool {
	return strings.Trim(g.GUID, "0") != "" && strings.Trim(g.GUID, "F") != ""
}
