module "github.com/example/quoted"

go 1.20

require (
	"github.com/creack/pty" v1.1.9
	`gopkg.in/check.v1` v1.0.0-20201130134442-10cb98267c6c // indirect
	github.com/pkg/errors "v0.9.1"
)

replace "github.com/creack/pty" => "github.com/creack/pty" v1.1.24
