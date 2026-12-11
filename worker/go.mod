module github.com/vel-app/vel/worker

go 1.27.4

require github.com/vel-app/vel/pkg v0.0.0

require (
	github.com/google/uuid v1.6.0 // indirect
	golang.org/x/net v0.64.0 // indirect
	golang.org/x/text v0.44.0 // indirect
)

replace github.com/vel-app/vel/pkg => ../pkg
