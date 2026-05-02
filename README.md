# deseciogo

Go client for the [deSEC](https://desec.io) DNS API.

## Installation

```bash
go get github.com/yay101/deseciogo
```

## Quick Start

```go
package main

import (
    "fmt"
    "github.com/yay101/deseciogo"
)

func main() {
    client := desecio.New("your-api-key")

    // List domains
    domains, err := client.Domains()
    if err != nil {
        panic(err)
    }

    // List records for a domain
    records, err := domains[0].Records()
    if err != nil {
        panic(err)
    }

    // Get a specific record
    record, err := domains[0].GetRecord("www", "A")
    if err != nil {
        panic(err)
    }
    fmt.Printf("%s -> %v\n", record.Name, record.Records)
}
```

## Record Management

### Single Operations

```go
domain := domains[0]

// Create
record, err := domain.CreateRecord("www", "A", 3600, []string{"1.2.3.4"})

// Update
updated, err := domain.UpdateRecord("www", "A", 7200, []string{"5.6.7.8"})

// Delete
err := domain.DeleteRecord("www", "A")

// Get specific record
record, err := domain.GetRecord("www", "A")
```

### Sync (Recommended)

Fetches all records, merges your changes, and atomically replaces the zone via PUT. Automatically retries on conflicts.

```go
changes := []desecio.RecordInput{
    {Subname: "www", Type: "A", TTL: 3600, Contents: []string{"1.2.3.4"}},
    {Subname: "mail", Type: "MX", TTL: 3600, Contents: []string{"10 mail.example.com."}},
    {Subname: "old", Type: "A", Contents: nil}, // nil = delete
}

result, err := domain.SyncRecords(changes)
```

### Transactions

Queue operations and commit atomically. Uses `SyncRecords` under the hood with automatic conflict resolution.

```go
tx := domain.Transaction()
tx.Create("api", "A", 3600, []string{"10.0.0.1"})
tx.Update("www", "A", 7200, []string{"5.6.7.8"})
tx.Delete("old", "A")

result, err := tx.Commit()
// result.Created, result.Updated, result.Deleted
```

## Supported Record Types

A, AAAA, CAA, CNAME, DNAME, DS, EUI48, EUI64, HINFO, HTTPS, KX, MX, NAPTR, NS, PTR, RP, SPF, SRV, SSHFP, SVCB, TLSA, TXT, URI

## API Reference

| Method | Description |
|--------|-------------|
| `New(apiKey)` | Create a new client |
| `client.Domains()` | List all domains |
| `client.CreateDomain(name)` | Create a new domain |
| `domain.Records()` | List all records |
| `domain.GetRecord(subname, type)` | Get a specific record |
| `domain.CreateRecord(subname, type, ttl, contents)` | Create a record |
| `domain.UpdateRecord(subname, type, ttl, contents)` | Update a record |
| `domain.DeleteRecord(subname, type)` | Delete a record |
| `domain.SyncRecords(changes)` | Atomic zone sync with retry |
| `domain.Transaction()` | Start a transaction |
