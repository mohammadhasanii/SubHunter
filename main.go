package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io/ioutil"
	"net"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/olekukonko/tablewriter"
)

type CrtShEntry struct {
	NameValue string `json:"name_value"`
}

var ports = []int{80, 443, 22, 21, 25, 3306, 5432}

// Spinner for loading
func spinner(done chan bool) {
	spinChars := []rune{'|', '/', '-', '\\'}
	i := 0
	for {
		select {
		case <-done:
			fmt.Print("\r") // clear line
			return
		default:
			fmt.Printf("\r%c Collecting subdomains...", spinChars[i%len(spinChars)])
			time.Sleep(150 * time.Millisecond)
			i++
		}
	}
}

// ValidateDomain ensures input is main domain, no http/https, no subdomain
func ValidateDomain(domain string) (string, error) {
	domain = strings.TrimSpace(strings.ToLower(domain))
	domain = strings.TrimPrefix(domain, "http://")
	domain = strings.TrimPrefix(domain, "https://")

	re := regexp.MustCompile(`^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$`)
	if !re.MatchString(domain) {
		return "", fmt.Errorf("Invalid domain format. Example: example.com")
	}

	labels := strings.Split(domain, ".")
	if len(labels) != 2 {
		return "", fmt.Errorf("Please enter a main domain only, not a subdomain. Example: example.com")
	}

	return domain, nil
}

// Detect provider and check if behind CDN
func detectProviderCDN(sub string) (provider string, behindCDN bool) {
	ips, err := net.LookupHost(sub)
	if err != nil || len(ips) == 0 {
		return "unknown", false
	}
	ip := ips[0]

	provider = "unknown"
	behindCDN = false

	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(fmt.Sprintf("https://ipwhois.app/json/%s", ip))
	if err == nil {
		defer resp.Body.Close()
		body, _ := ioutil.ReadAll(resp.Body)
		var data struct {
			Org string `json:"org"`
			ASN string `json:"asn"`
		}
		json.Unmarshal(body, &data)
		if data.Org != "" {
			provider = data.Org
		}
		cdnASNs := []string{"AS13335", "AS6453", "AS9370", "AS9371"} // Cloudflare, Akamai, ArvanCloud
		for _, asn := range cdnASNs {
			if strings.Contains(data.ASN, asn) {
				behindCDN = true
				break
			}
		}
	}

	httpClient := &http.Client{Timeout: 2 * time.Second}
	resp2, err := httpClient.Get("http://" + sub)
	if err == nil {
		defer resp2.Body.Close()
		server := strings.ToLower(resp2.Header.Get("Server"))
		via := strings.ToLower(resp2.Header.Get("Via"))
		xcdn := strings.ToLower(resp2.Header.Get("X-CDN"))
		cf := strings.ToLower(resp2.Header.Get("CF-Cache-Status"))
		if strings.Contains(server, "cloudflare") || strings.Contains(via, "cloudflare") ||
			strings.Contains(xcdn, "cloudflare") || cf != "" {
			behindCDN = true
			if provider == "unknown" {
				provider = "Cloudflare"
			}
		}
		if strings.Contains(server, "arvan") || strings.Contains(via, "arvan") ||
			strings.Contains(xcdn, "arvan") {
			behindCDN = true
			if provider == "unknown" {
				provider = "ArvanCloud"
			}
		}
	}

	return provider, behindCDN
}

// Check open ports concurrently
func checkPorts(ip string) []string {
	openPorts := []string{}
	var wg sync.WaitGroup
	var mu sync.Mutex
	sem := make(chan struct{}, 20)

	for _, port := range ports {
		wg.Add(1)
		sem <- struct{}{}
		go func(p int) {
			defer wg.Done()
			address := fmt.Sprintf("%s:%d", ip, p)
			conn, err := net.DialTimeout("tcp", address, 500*time.Millisecond)
			if err == nil {
				mu.Lock()
				openPorts = append(openPorts, fmt.Sprintf("%d", p))
				mu.Unlock()
				conn.Close()
			}
			<-sem
		}(port)
	}
	wg.Wait()
	return openPorts
}

// Fetch subdomains from crt.sh
func fetchSubdomains(domain string) map[string]struct{} {
	client := &http.Client{Timeout: 30 * time.Second}
	url := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", domain)
	resp, err := client.Get(url)
	if err != nil {
		fmt.Println("\nError fetching subdomains:", err)
		return map[string]struct{}{}
	}
	defer resp.Body.Close()
	body, _ := ioutil.ReadAll(resp.Body)

	var entries []CrtShEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		return map[string]struct{}{}
	}

	subs := make(map[string]struct{})
	for _, entry := range entries {
		names := strings.Split(entry.NameValue, "\n")
		for _, name := range names {
			clean := strings.TrimSpace(name)
			if clean != "" {
				subs[clean] = struct{}{}
			}
		}
	}
	return subs
}

// Display results in table
func DisplayResults(subdomains map[string]struct{}, domain string) {
	sortedSubs := make([]string, 0, len(subdomains))
	for sub := range subdomains {
		sortedSubs = append(sortedSubs, sub)
	}
	sort.Strings(sortedSubs)

	table := tablewriter.NewWriter(os.Stdout)
	table.SetHeader([]string{"Subdomain", "IP", "Sub", "Ports (if not CDN)", "Provider", "BehindCDN"})
	table.SetAutoWrapText(false)
	table.SetRowLine(true)

	var wg sync.WaitGroup
	type Result struct {
		Sub       string
		IP        string
		IsSub     string
		Ports     string
		Provider  string
		BehindCDN string
	}
	resultsChan := make(chan Result, len(sortedSubs))
	sem := make(chan struct{}, 20)

	for _, sub := range sortedSubs {
		wg.Add(1)
		sem <- struct{}{}
		go func(s string) {
			defer wg.Done()
			defer func() { <-sem }()
			ips, err := net.LookupHost(s)
			if err != nil || len(ips) == 0 {
				resultsChan <- Result{
					Sub:       s,
					IP:        "not resolved",
					IsSub:     "true",
					Ports:     "",
					Provider:  "",
					BehindCDN: "",
				}
				return
			}
			ip := ips[0]
			isSub := "true"
			if strings.TrimSpace(s) == domain {
				isSub = "false"
			}
			provider, behindCDN := detectProviderCDN(s)
			var portsStr string
			if !behindCDN {
				ports := checkPorts(ip)
				portsStr = strings.Join(ports, ", ")
			} else {
				portsStr = ""
			}
			resultsChan <- Result{
				Sub:       s,
				IP:        ip,
				IsSub:     isSub,
				Ports:     portsStr,
				Provider:  provider,
				BehindCDN: fmt.Sprintf("%v", behindCDN),
			}
		}(sub)
	}

	wg.Wait()
	close(resultsChan)

	for res := range resultsChan {
		table.Append([]string{res.Sub, res.IP, res.IsSub, res.Ports, res.Provider, res.BehindCDN})
	}

	table.Render()
}

func main() {
	reader := bufio.NewReader(os.Stdin)

	for {
		var domain string
		for {
			fmt.Print("Enter main domain (without http/https and subdomains): ")
			input, _ := reader.ReadString('\n')
			validDomain, err := ValidateDomain(input)
			if err != nil {
				fmt.Println("Error:", err)
				continue
			}
			domain = validDomain
			break
		}

		fmt.Println("✅ Domain accepted:", domain)

		done := make(chan bool)
		go spinner(done)
		subdomains := fetchSubdomains(domain)
		done <- true

		if len(subdomains) == 0 {
			fmt.Println("No subdomains found or request failed.")
		} else {
			DisplayResults(subdomains, domain)
		}

		fmt.Print("\nDo you want to scan another domain? (y/n): ")
		choice, _ := reader.ReadString('\n')
		choice = strings.TrimSpace(strings.ToLower(choice))
		if choice != "y" {
			fmt.Println("\nExiting program. Press Enter to close.")
			reader.ReadString('\n')
			break
		}
	}
}
