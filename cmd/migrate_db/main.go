package main

import (
	"database/sql"
	"fmt"
	"log"

	_ "github.com/glebarez/go-sqlite"
	"github.com/lanyi1998/DNSlog-GO/internal/database"
)

func main() {
	db, err := sql.Open("sqlite", "dnslog.db")
	if err != nil {
		log.Fatal(err)
	}
	defer db.Close()

	if err := db.Ping(); err != nil {
		log.Fatal("打开数据库失败: ", err)
	}
	if err := database.RunMigrations(db); err != nil {
		log.Fatal("数据库迁移失败，已回滚: ", err)
	}

	rows, err := db.Query("SELECT version, name, applied_at FROM schema_migrations ORDER BY version")
	if err != nil {
		log.Fatal("读取迁移版本失败: ", err)
	}
	defer rows.Close()

	fmt.Println("数据库迁移完成，当前版本：")
	for rows.Next() {
		var version int
		var name string
		var appliedAt int64
		if err := rows.Scan(&version, &name, &appliedAt); err != nil {
			log.Fatal(err)
		}
		fmt.Printf("  v%d  %s  applied_at=%d\n", version, name, appliedAt)
	}
}
