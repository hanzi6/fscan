package WebScan

import (
	"crypto/md5"
	"fmt"
	"github.com/shadow1ng/fscan/WebScan/info"
	"github.com/shadow1ng/fscan/common"
	"regexp"
)

type CheckDatas struct {
	Body     []byte
	Headers  string
	CertInfo string // TLS certificate info for "cert" type matching
}

func InfoCheck(Url string, CheckData *[]CheckDatas) []string {
	var matched bool
	var infoname []string

	for _, data := range *CheckData {
		for _, rule := range info.RuleDatas {
			// Handle different rule types
			switch rule.Type {
			case "code", "body":
				// Match against response body
				matched, _ = regexp.MatchString(rule.Rule, string(data.Body))
			case "headers", "header", "cookie":
				// Match against response headers (cookies are in headers)
				matched, _ = regexp.MatchString(rule.Rule, data.Headers)
			case "cert":
				// Match against TLS certificate info
				if data.CertInfo != "" {
					matched, _ = regexp.MatchString(rule.Rule, data.CertInfo)
				} else {
					matched = false
				}
			case "index":
				// For backward compatibility, match against body
				matched, _ = regexp.MatchString(rule.Rule, string(data.Body))
			default:
				// Default to header matching for unknown types
				matched, _ = regexp.MatchString(rule.Rule, data.Headers)
			}

			if matched == true {
				infoname = append(infoname, rule.Name)
			}
		}
		//flag, name := CalcMd5(data.Body)

		//if flag == true {
		//	infoname = append(infoname, name)
		//}
	}

	infoname = removeDuplicateElement(infoname)

	if len(infoname) > 0 {
		result := fmt.Sprintf("[+] InfoScan %-25v %s ", Url, infoname)
		common.LogSuccess(result)
		return infoname
	}
	return []string{""}
}

func CalcMd5(Body []byte) (bool, string) {
	has := md5.Sum(Body)
	md5str := fmt.Sprintf("%x", has)
	for _, md5data := range info.Md5Datas {
		if md5str == md5data.Md5Str {
			return true, md5data.Name
		}
	}
	return false, ""
}

func removeDuplicateElement(languages []string) []string {
	result := make([]string, 0, len(languages))
	temp := map[string]struct{}{}
	for _, item := range languages {
		if _, ok := temp[item]; !ok {
			temp[item] = struct{}{}
			result = append(result, item)
		}
	}
	return result
}
