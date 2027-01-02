package storage

import (
	"testing"
	"time"
)

func TestMySQLConfigIdleTimeout(t *testing.T) {
	for _, tc := range []struct {
		name, dsn, param string
		idle             time.Duration
		bad              bool
	}{
		{name: "no params", dsn: "u:p@tcp(db:3306)/v", param: "10", idle: 10 * time.Second},
		{name: "other params kept", dsn: "u:p@tcp(db:3306)/v?tls=false&sql_mode=ANSI", param: "10", idle: 10 * time.Second},
		{name: "the DSN wins", dsn: "u:p@tcp(db:3306)/v?wait_timeout=60", param: "60", idle: time.Minute},
		{name: "not a number", dsn: "u:p@tcp(db:3306)/v?wait_timeout=soon", bad: true},
		{name: "zero", dsn: "u:p@tcp(db:3306)/v?wait_timeout=0", bad: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, idle, err := mysqlConfig(tc.dsn)
			if tc.bad {
				if err == nil {
					t.Fatal("accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.Params["wait_timeout"]; got != tc.param || idle != tc.idle {
				t.Errorf("wait_timeout = %q, idle = %v; want %q, %v", got, idle, tc.param, tc.idle)
			}
			if tc.name == "other params kept" && cfg.Params["sql_mode"] != "ANSI" {
				t.Errorf("lost a parameter: %v", cfg.Params)
			}
		})
	}
}
