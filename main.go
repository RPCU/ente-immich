package main

import (
	"os"

	"github.com/RPCU/ente-immich/cmd"
)

func main() {
	os.Exit(cmd.Execute(os.Args[1:]))
}
