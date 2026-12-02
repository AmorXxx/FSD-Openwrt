module local/fsd-service

go 1.27.4

require (
	github.com/miekg/dns v1.1.69
	golang.org/x/net v0.47.0
	golang.org/x/sys v0.38.0
	gopkg.in/yaml.v3 v3.0.1
)

require (
	golang.org/x/mod v0.30.0 // indirect
	golang.org/x/sync v0.18.0 // indirect
	golang.org/x/text v0.31.0 // indirect
	golang.org/x/tools v0.39.0 // indirect
)

// Fixed x/net v0.47.0 subset with the documented FSD HTTP/2 refusal patch.
replace golang.org/x/net => ./third_party/x-net
