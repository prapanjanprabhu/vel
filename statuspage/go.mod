module github.com/vel-app/vel/statuspage

go 1.27.5

replace github.com/vel-app/vel/pkg => ../pkg

require (
	github.com/google/uuid v1.6.0
	github.com/jackc/pgx/v5 v5.14.1
	github.com/vel-app/vel/migrations v0.0.0-00010101000000-000000000000
	github.com/vel-app/vel/pkg v0.0.0
)

require (
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.4 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/text v0.44.0 // indirect
)

replace github.com/vel-app/vel/migrations => ../migrations
