package version

import "runtime"

const Product = "Overcast"

var Version = "1.0.0-alpha.1"

type Info struct {
	Product   string `json:"product"`
	Version   string `json:"version"`
	GoVersion string `json:"go_version"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
}

func Current() Info {
	return Info{Product: Product, Version: Version, GoVersion: runtime.Version(), OS: runtime.GOOS, Arch: runtime.GOARCH}
}
