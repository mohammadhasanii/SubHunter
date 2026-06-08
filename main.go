package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/olekukonko/tablewriter"
)

const version = "2.0.0"

var ports = []int{80, 443, 22, 21, 25, 3306, 5432, 8080, 8443}

var cdnHeaders = map[string]string{
	"cf-ray":             "Cloudflare",
	"cf-cache-status":    "Cloudflare",
	"x-amz-cf-id":        "CloudFront",
	"x-amz-cf-pop":       "CloudFront",
	"x-cache":            "", // generic, check value
	"x-fastly-request-id": "Fastly",
	"x-served-by":        "Fastly",
	"x-cdn":              "",
	"x-arvan-cache":      "ArvanCloud",
	"x-irgc":             "ArvanCloud",
}

var cdnServerKeywords = []string{
	"cloudflare", "arvancloud", "fastly", "akamai", "imperva",
	"incapsula", "sucuri", "stackpath", "bunnycdn", "keycdn",
}

type CrtShEntry struct {
	NameValue string `json:"name_value"`
}

func banner() {
	fmt.Println()
	fmt.Println("  ╔══════════════════════════════════╗")
	fmt.Printf("  ║   SubHunter v%s               ║\n", version)
	fmt.Println("  ║   Subdomain Recon Tool           ║")
	fmt.Println("  ╚══════════════════════════════════╝")
	fmt.Println()
}

func validateDomain(domain string) (string, error) {
	domain = strings.TrimSpace(strings.ToLower(domain))
	domain = strings.TrimPrefix(domain, "http://")
	domain = strings.TrimPrefix(domain, "https://")
	domain = strings.TrimSuffix(domain, "/")

	re := regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$`)
	if !re.MatchString(domain) {
		return "", fmt.Errorf("invalid format — example: example.com")
	}
	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("enter root domain only — example: example.com")
	}
	return domain, nil
}

func httpGet(url string, timeout time.Duration, retries int) (*http.Response, error) {
	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	var lastErr error
	for i := 0; i <= retries; i++ {
		if i > 0 {
			time.Sleep(time.Duration(i) * 500 * time.Millisecond)
		}
		resp, err := client.Get(url)
		if err == nil {
			return resp, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

func fetchCrtSh(domain string) map[string]struct{} {
	subs := make(map[string]struct{})
	url := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", domain)
	resp, err := httpGet(url, 30*time.Second, 2)
	if err != nil {
		return subs
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)

	var entries []CrtShEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		return subs
	}
	for _, e := range entries {
		for _, name := range strings.Split(e.NameValue, "\n") {
			clean := strings.TrimSpace(strings.ToLower(name))
			if clean != "" && !strings.HasPrefix(clean, "*") {
				subs[clean] = struct{}{}
			}
		}
	}
	return subs
}

func fetchHackerTarget(domain string) map[string]struct{} {
	subs := make(map[string]struct{})
	url := fmt.Sprintf("https://api.hackertarget.com/hostsearch/?q=%s", domain)
	resp, err := httpGet(url, 20*time.Second, 2)
	if err != nil {
		return subs
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	lines := strings.Split(string(body), "\n")
	for _, line := range lines {
		parts := strings.SplitN(line, ",", 2)
		if len(parts) >= 1 {
			sub := strings.TrimSpace(strings.ToLower(parts[0]))
			if sub != "" && strings.HasSuffix(sub, "."+domain) {
				subs[sub] = struct{}{}
			}
		}
	}
	return subs
}

func fetchSubdomains(domain string) map[string]struct{} {
	combined := make(map[string]struct{})
	var mu sync.Mutex
	var wg sync.WaitGroup

	sources := []func(string) map[string]struct{}{
		fetchCrtSh,
		fetchHackerTarget,
	}

	for _, fn := range sources {
		wg.Add(1)
		go func(f func(string) map[string]struct{}) {
			defer wg.Done()
			result := f(domain)
			mu.Lock()
			for k, v := range result {
				combined[k] = v
			}
			mu.Unlock()
		}(fn)
	}
	wg.Wait()
	return combined
}

func detectCDN(sub string) (provider string, behind bool) {
	resp, err := httpGet("http://"+sub, 4*time.Second, 1)
	if err != nil {
		resp, err = httpGet("https://"+sub, 4*time.Second, 1)
		if err != nil {
			return "unknown", false
		}
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)

	headers := resp.Header
	server := strings.ToLower(headers.Get("Server"))

	for _, kw := range cdnServerKeywords {
		if strings.Contains(server, kw) {
			name := strings.Title(kw)
			return name, true
		}
	}

	for header, name := range cdnHeaders {
		val := strings.ToLower(headers.Get(header))
		if val != "" {
			if name != "" {
				return name, true
			}
			return "CDN", true
		}
	}

	return "unknown", false
}

func checkPorts(ip string) []string {
	var open []string
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 20)

	for _, port := range ports {
		wg.Add(1)
		sem <- struct{}{}
		go func(p int) {
			defer wg.Done()
			defer func() { <-sem }()
			conn, err := net.DialTimeout("tcp", fmt.Sprintf("%s:%d", ip, p), 600*time.Millisecond)
			if err == nil {
				conn.Close()
				mu.Lock()
				open = append(open, fmt.Sprintf("%d", p))
				mu.Unlock()
			}
		}(port)
	}
	wg.Wait()
	return open
}

func displayResults(subdomains map[string]struct{}, domain string) {
	sorted := make([]string, 0, len(subdomains))
	for s := range subdomains {
		sorted = append(sorted, s)
	}
	sort.Strings(sorted)

	type Result struct {
		Sub      string
		IP       string
		Ports    string
		Provider string
		CDN      string
	}

	results := make([]Result, len(sorted))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 15)
	var done int32

	fmt.Printf("\n  Scanning %d subdomains...\n\n", len(sorted))

	for i, sub := range sorted {
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, s string) {
			defer wg.Done()
			defer func() { <-sem }()

			r := Result{Sub: s}
			ips, err := net.LookupHost(s)
			if err != nil || len(ips) == 0 {
				r.IP = "—"
				r.CDN = "—"
				r.Provider = "—"
				r.Ports = "—"
			} else {
				r.IP = ips[0]
				provider, behind := detectCDN(s)
				r.Provider = provider
				if behind {
					r.CDN = "yes"
					r.Ports = "—"
				} else {
					r.CDN = "no"
					open := checkPorts(r.IP)
					if len(open) > 0 {
						r.Ports = strings.Join(open, ", ")
					} else {
						r.Ports = "none"
					}
				}
			}
			results[idx] = r

			n := atomic.AddInt32(&done, 1)
			fmt.Printf("\r  Progress: %d/%d", n, len(sorted))
		}(i, sub)
	}

	wg.Wait()
	fmt.Println()
	fmt.Println()

	table := tablewriter.NewWriter(os.Stdout)
	table.SetHeader([]string{"Subdomain", "IP", "Provider", "CDN", "Open Ports"})
	table.SetAutoWrapText(false)
	table.SetBorder(true)
	table.SetRowLine(false)
	table.SetHeaderAlignment(tablewriter.ALIGN_LEFT)
	table.SetAlignment(tablewriter.ALIGN_LEFT)
	table.SetHeaderColor(
		tablewriter.Colors{tablewriter.Bold},
		tablewriter.Colors{tablewriter.Bold},
		tablewriter.Colors{tablewriter.Bold},
		tablewriter.Colors{tablewriter.Bold},
		tablewriter.Colors{tablewriter.Bold},
	)

	for _, r := range results {
		table.Append([]string{r.Sub, r.IP, r.Provider, r.CDN, r.Ports})
	}
	table.Render()
}

func main() {
	banner()
	reader := bufio.NewReader(os.Stdin)

	for {
		fmt.Print("  Domain: ")
		input, _ := reader.ReadString('\n')
		domain, err := validateDomain(input)
		if err != nil {
			fmt.Printf("  Error: %s\n\n", err)
			continue
		}

		fmt.Printf("  Fetching subdomains for %s...\n", domain)
		start := time.Now()
		subs := fetchSubdomains(domain)

		if len(subs) == 0 {
			fmt.Println("  No subdomains found.")
		} else {
			fmt.Printf("  Found %d subdomains (%.1fs)\n", len(subs), time.Since(start).Seconds())
			displayResults(subs, domain)
		}

		fmt.Print("\n  Scan another domain? (y/n): ")
		choice, _ := reader.ReadString('\n')
		if strings.TrimSpace(strings.ToLower(choice)) != "y" {
			fmt.Println("\n  Done.")
			break
		}
		fmt.Println()
	}
}
