package main

import (
	"fmt"
	"github.com/shadow1ng/fscan/Plugins"
	"github.com/shadow1ng/fscan/common"
	"os"
	"time"
)

func main() {
	start := time.Now()
	var Info common.HostInfo
	common.Flag(&Info)

	// 检查是否有利用模式的参数
	hasExploitParams := common.SQLQuery != "" || common.PrivilegeEsc || common.ShellCommand != ""

	// 如果指定了目标，执行扫描
	if Info.Host != "" {
		common.Parse(&Info)
		Plugins.Scan(Info)
	}

	// 扫描完成后，处理利用参数
	if hasExploitParams {
		if len(common.SavedCreds) == 0 {
			fmt.Println("[-] Error: No credentials found from scan. Please ensure a target was specified with -h")
			os.Exit(1)
		}
		HandleExploitCommands()
	}

	if !hasExploitParams {
		fmt.Printf("[*] 扫描结束,耗时: %s\n", time.Since(start))
	} else {
		fmt.Printf("[*] 利用任务结束,耗时: %s\n", time.Since(start))
	}
}

// HandleExploitCommands 处理利用命令
func HandleExploitCommands() {
	if len(common.SavedCreds) == 0 {
		fmt.Println("[-] Error: No credentials available. Run scan first.")
		return
	}

	fmt.Printf("\n[*] Found %d saved credential(s)\n", len(common.SavedCreds))

	// 显示保存的凭证
	for i, cred := range common.SavedCreds {
		fmt.Printf("    [%d] %s://%s:%s@%s:%s\n", i+1, cred.DBType, cred.Username, cred.Password, cred.Host, cred.Port)
	}

	// 使用第一个凭证执行命令
	cred := common.SavedCreds[0]
	fmt.Printf("\n[*] Using credential: %s://%s@%s:%s\n", cred.DBType, cred.Username, cred.Host, cred.Port)

	// 执行SQL查询
	if common.SQLQuery != "" {
		fmt.Printf("\n[*] Executing SQL: %s\n", common.SQLQuery)
		result := Plugins.ExecuteSQL(cred.DBType, cred.Host, cred.Port, cred.Username, cred.Password, common.SQLQuery)
		DisplaySQLResult(result)
	}

	// 尝试提权
	if common.PrivilegeEsc {
		fmt.Printf("\n[*] Attempting privilege escalation...\n")
		results := Plugins.AttemptPrivilegeEscalation(cred.DBType, cred.Host, cred.Port, cred.Username, cred.Password)
		DisplayPrivEscResults(results)
	}

	// 执行系统命令
	if common.ShellCommand != "" {
		fmt.Printf("\n[*] Executing shell command: %s\n", common.ShellCommand)
		results := Plugins.ExecuteShellCommand(cred.DBType, cred.Host, cred.Port, cred.Username, cred.Password, common.ShellCommand)
		DisplayShellResults(results)
	}
}

// DisplaySQLResult 显示SQL执行结果
func DisplaySQLResult(result Plugins.SQLExecuteResult) {
	if result.Success {
		fmt.Printf("[+] SQL executed successfully\n")
		if len(result.Rows) > 0 {
			fmt.Printf("[*] Returned %d row(s)\n", len(result.Rows))
			// 打印表头
			if len(result.Rows) > 0 {
				var headers []string
				for k := range result.Rows[0] {
					headers = append(headers, k)
				}
				fmt.Printf("    [")
				for i, h := range headers {
					if i > 0 {
						fmt.Printf(" | ")
					}
					fmt.Printf("%s", h)
				}
				fmt.Printf("]\n")

				// 打印数据行
				for _, row := range result.Rows {
					fmt.Printf("    [")
					for i, h := range headers {
						if i > 0 {
							fmt.Printf(" | ")
						}
						fmt.Printf("%s", row[h])
					}
					fmt.Printf("]\n")
				}
			}
		}
	} else {
		fmt.Printf("[-] SQL execution failed: %s\n", result.Error)
	}
}

// DisplayPrivEscResults 显示提权结果
func DisplayPrivEscResults(results []Plugins.ExploitResult) {
	fmt.Printf("\n[*] Privilege Escalation Results:\n")
	successCount := 0

	for _, r := range results {
		if r.Success {
			successCount++
			fmt.Printf("    [+] %s: SUCCESS\n", r.Method)
			if r.Output != "" {
				fmt.Printf("        Output: %s\n", r.Output)
			}
		} else {
			fmt.Printf("    [-] %s: FAILED\n", r.Method)
			if r.Error != "" {
				fmt.Printf("        Error: %s\n", r.Error)
			}
		}
		fmt.Printf("        Time: %s\n\n", r.Timestamp)
	}

	fmt.Printf("[*] Summary: %d/%d methods succeeded\n", successCount, len(results))
}

// DisplayShellResults 显示命令执行结果
func DisplayShellResults(results []Plugins.ExploitResult) {
	fmt.Printf("\n[*] Command Execution Results:\n")

	for _, r := range results {
		if r.Success {
			fmt.Printf("    [+] %s: SUCCESS\n", r.Method)
			if r.Output != "" {
				fmt.Printf("        Output:\n")
				for _, line := range splitLines(r.Output) {
					fmt.Printf("            %s\n", line)
				}
			}
		} else {
			fmt.Printf("    [-] %s: FAILED\n", r.Method)
			if r.Error != "" {
				fmt.Printf("        Error: %s\n", r.Error)
			}
		}
		fmt.Printf("        Time: %s\n\n", r.Timestamp)
	}
}

func splitLines(s string) []string {
	if s == "" {
		return []string{}
	}
	var lines []string
	current := ""
	for _, c := range s {
		if c == '\n' {
			lines = append(lines, current)
			current = ""
		} else {
			current += string(c)
		}
	}
	if current != "" {
		lines = append(lines, current)
	}
	return lines
}
