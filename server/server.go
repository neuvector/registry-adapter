package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/neuvector/neuvector/share"
	scanUtils "github.com/neuvector/neuvector/share/scan"
	"github.com/neuvector/neuvector/share/utils"
	"github.com/neuvector/registry-adapter/config"
	log "github.com/sirupsen/logrus"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	scanReportURL    = "/endpoint/api/v1/scan/"
	scanEndpoint     = "/endpoint/api/v1/scan"
	metadataEndpoint = "/endpoint/api/v1/metadata"
	adapterHttpsPort = "9443"
	adapterHttpPort  = "8090"
	certFile         = "/etc/neuvector/certs/ssl-cert.pem"
	keyFile          = "/etc/neuvector/certs/ssl-cert.key"

	reportSuffixURL = "/report"

	rpcTimeout      = time.Minute * 20
	expirationTime  = time.Minute * 25
	pruneTime       = time.Minute * 60
	reportCheckTime = "10"
)

var (
	workloadID     Counter
	concurrentJobs Counter
)

var serverConfig config.ServerConfig

var (
	MimeOCI                = "application/vnd.oci.image.manifest.v1+json"
	MimeDockerIM           = "application/vnd.docker.distribution.manifest.v2+json"
	MimeSecurityVulnReport = "application/vnd.security.vulnerability.report; version=1.1"
	nvScanner              = ScannerSpec{
		Name:    "NeuVector",
		Vendor:  "NeuVector",
		Version: "",
	}

	reportCache      = ReportData{ScanReports: make(map[string]ScanReport)}
	scanRequestQueue = ScanRequestQueue{}
)

func GenerateDefaultTLSCertificate() error {
	// Generate private key
	privKey, err := rsa.GenerateKey(rand.Reader, 4096)
	if err != nil {
		return fmt.Errorf("failed to generate private key: %w", err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(2030),
		Subject: pkix.Name{
			Country:            []string{"US"},
			Organization:       []string{"NeuVector Inc."},
			OrganizationalUnit: []string{"Neuvector"},
			Locality:           []string{"San Jose"},
			Province:           []string{"California"},
			CommonName:         "Neuvector",
		},
		NotBefore:   time.Now().Add(time.Hour * -1), // Give it some room for timing skew.
		NotAfter:    time.Now().AddDate(1, 0, 0),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment,
		DNSNames:    []string{"Neuvector"},
	}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, &privKey.PublicKey, privKey)
	if err != nil {
		return fmt.Errorf("failed to create certificate: %w", err)
	}

	certfile, err := os.OpenFile(certFile, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("failed to open certificate file: %w", err)
	}

	defer certfile.Close()

	keyfile, err := os.OpenFile(keyFile, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return fmt.Errorf("failed to open key file: %w", err)
	}

	defer keyfile.Close()

	if err := pem.Encode(certfile, &pem.Block{Type: "CERTIFICATE", Bytes: cert}); err != nil {
		return fmt.Errorf("failed to encode certificate file: %w", err)
	}

	if err := pem.Encode(keyfile, &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privKey)}); err != nil {
		return fmt.Errorf("failed to encode key file: %w", err)
	}

	return nil
}

// InitializeServer sets up the go routines and http handlers to handle requests from Harbor.
func InitializeServer(config *config.ServerConfig) {
	serverConfig = *config
	log.SetLevel(config.LogLevel)
	workloadID = Counter{count: 1}
	concurrentJobs = Counter{count: 0}
	defer http.DefaultClient.CloseIdleConnections()
	_, err := GetControllerServiceClient(serverConfig.ControllerIP, serverConfig.ControllerPort)
	if err != nil {
		log.WithFields(log.Fields{"error": err}).Error("Error establishing grpc connection to controller")
		return
	}
	for nvScanner.Version == "" {
		time.Sleep(time.Second * 3)
		_, _, err := pollMaxConcurrent()
		if err != nil {
			log.WithError(err).Error("failed to get the maximum scanner numbers")
		}
	}
	http.HandleFunc("/", unhandled)
	http.HandleFunc(metadataEndpoint, authenticateHarbor(metadata))
	http.HandleFunc(scanEndpoint, authenticateHarbor(scan))
	http.HandleFunc(scanReportURL, authenticateHarbor(scanResult))
	go processQueue()
	go pruneOldEntries()

	for {
		var err error
		if serverConfig.ServerProto == "https" {
			log.Debug("Start https")

			// Check if the certificate is present.  If not, generate one.
			// Note: For other errors, let it retry in server.ListenAndServeTLS().
			certMissing := false
			if _, err := os.Stat(certFile); os.IsNotExist(err) {
				certMissing = true
			}
			if _, err := os.Stat(keyFile); os.IsNotExist(err) {
				certMissing = true
			}

			if certMissing {
				log.Info("no TLS certificate is detected.  Generating one...")
				if err := GenerateDefaultTLSCertificate(); err != nil {
					log.WithError(err).Fatal("failed to generate default tls certificate")
				}
				log.Info("TLS certificate is generated.")
			}

			tlsconfig := &tls.Config{
				MinVersion:   tls.VersionTLS11,
				CipherSuites: utils.GetSupportedTLSCipherSuites(),
			}
			server := &http.Server{
				Addr:      fmt.Sprintf(":%s", adapterHttpsPort),
				TLSConfig: tlsconfig,
				// ReadTimeout:  time.Duration(5) * time.Second,
				// WriteTimeout: time.Duration(35) * time.Second,
				TLSNextProto: make(map[string]func(*http.Server, *tls.Conn, http.Handler), 0), // disable http/2
			}
			err = server.ListenAndServeTLS(certFile, keyFile)
		} else {
			log.Debug("Start http")
			err = http.ListenAndServe(fmt.Sprintf(":%s", adapterHttpPort), nil)
		}

		if err != nil {
			log.WithFields(log.Fields{"error": err}).Error("Error starting server")
			time.Sleep(time.Second * 5)
		} else {
			break
		}
	}
}

// unhandled is the default response for unhandled urls.
func unhandled(w http.ResponseWriter, req *http.Request) {
	log.WithFields(log.Fields{"URL": req.URL.String()}).Debug()
	defer req.Body.Close()

	http.NotFound(w, req)
	log.WithFields(log.Fields{"endpoint": req.URL}).Warning("Unhandled HTTP Endpoint")
}

// authenticateHarbor wraps other handlerfuncs with basic authentication.
func authenticateHarbor(function http.HandlerFunc) http.HandlerFunc {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch authType := strings.ToLower(serverConfig.Auth.AuthorizationType); authType {
		case "basic":
			incUserName, incPass, ok := r.BasicAuth()
			if ok {
				username := os.Getenv(serverConfig.Auth.UsernameVariable)
				pass := os.Getenv(serverConfig.Auth.PasswordVariable)
				if incUserName == username && incPass == pass {
					log.Debug("Authentication successful")
					function.ServeHTTP(w, r)
					return
				}
				http.Error(w, "Incorrect username or password", http.StatusUnauthorized)
				log.Warn("Incorrect username or password")
			}
		default:
			log.WithFields(log.Fields{"auth type": authType}).Error("Unsupported authentication type")
		}
	})
}

// metadata returns the basic metadata harbor requests regularly from the adapter.
func metadata(w http.ResponseWriter, req *http.Request) {
	log.WithFields(log.Fields{"URL": req.URL.String()}).Debug()
	defer req.Body.Close()

	properties := map[string]string{
		"harbor.scanner-adapter/scanner-type": "os-package-vulnerability",
	}
	metadata := ScannerAdapterMetadata{
		Scanner: nvScanner,
		Capabilities: []Capability{
			{
				Type: "vulnerability",
				ConsumeMIMEs: []string{
					MimeOCI,
					MimeDockerIM,
				},
				ProduceMIMEs: []string{
					MimeSecurityVulnReport,
				},
			},
		},
		Properties: properties,
	}
	mimeVer := map[string]string{"version": "1.0"}
	header := mimestring("application", "vnd.scanner.adapter.metadata+json", mimeVer)
	w.Header().Set("Content-Type", header)
	w.WriteHeader(http.StatusOK)

	err := json.NewEncoder(w).Encode(metadata)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		log.WithFields(log.Fields{"error": err}).Error("json encoder error")
	}
}

// scan translates incoming requests into ScanRequest and queues them for processing.
func scan(w http.ResponseWriter, req *http.Request) {
	log.WithFields(log.Fields{"URL": req.URL.String()}).Debug()
	defer req.Body.Close()

	scanRequest := ScanRequest{}
	err := json.NewDecoder(req.Body).Decode(&scanRequest)
	if err != nil {
		log.WithFields(log.Fields{"error": err}).Error("json unmarshal error")
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	scanRequest.Authorization = req.Header.Get("Authorization")

	// Add to resultmap with wait http code
	w.WriteHeader(http.StatusAccepted)

	workloadID.Lock()
	scanRequestQueue.Lock()
	scanId := ScanRequestReturn{ID: fmt.Sprintf("%v", workloadID.GetNoLock())}
	scanRequest.WorkloadID = scanId.ID
	scanRequestQueue.Enqueue(scanRequest)
	log.WithFields(log.Fields{"workloadid": scanId, "auth": scanRequest.Authorization, "registry": scanRequest.Registry, "artifact": scanRequest.Artifact}).Debug("Scan request received")
	workloadID.Increment()
	scanRequestQueue.Unlock()
	workloadID.Unlock()

	reportCache.Lock()
	expirationTime := generateExpirationTime()
	ScanReport := ScanReport{Status: http.StatusFound, ExpirationTime: expirationTime}
	reportCache.ScanReports[scanId.ID] = ScanReport
	reportCache.Unlock()

	err = json.NewEncoder(w).Encode(scanId)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		log.WithFields(log.Fields{"error": err}).Error("json encoder error")
		return
	}
	log.WithFields(log.Fields{}).Debug("End of scan request.")
}

// processQueue goes through the queue in first-in-first-out order if concurrent jobs are less than the maximum allowed jobs.
func processQueue() {
	for {
		time.Sleep(time.Duration(serverConfig.DequeueInterval * float64(time.Second)))

		scanRequestQueue.Lock()
		if scanRequestQueue.Length() > 0 {
			concurrentJobs.Lock()
			availableScanners, usingCredits, err := pollMaxConcurrent()
			if err != nil {
				scanRequestQueue.Unlock()
				concurrentJobs.Unlock()
				log.WithFields(log.Fields{"error": err}).Error("Error retrieving available scanners")
				continue
			}
			// AvailableScanCredits already excludes in-flight scans, so a positive
			// value alone means a slot is free. MaxScanners is total capacity, so
			// it must still be compared against jobs already dispatched here.
			var canDispatch bool
			if usingCredits {
				canDispatch = availableScanners > 0
			} else {
				canDispatch = uint32(concurrentJobs.GetNoLock()) <= availableScanners
			}
			if canDispatch {
				job := scanRequestQueue.Dequeue()
				go processScanTask(job)
				concurrentJobs.Increment()
				scanRequestQueue.Unlock()
			} else {
				scanRequestQueue.Unlock()
				concurrentJobs.Unlock()
				log.Debug("Concurrent job limit reached, waiting to resume")
				time.Sleep(serverConfig.GateRetryDelay)
				continue
			}
			concurrentJobs.Unlock()
		} else {
			scanRequestQueue.Unlock()
		}
	}
}

// processScanTask sends the ScanRequest to the controller, which creates tasks for the attached scanners.
// Afterwards, the result is added to the saved scan reports.
func processScanTask(scanRequest ScanRequest) {
	client, err := GetControllerServiceClient(serverConfig.ControllerIP, serverConfig.ControllerPort)
	if err != nil {
		reportCache.Lock()
		report := reportCache.ScanReports[scanRequest.WorkloadID]
		report.Status = http.StatusInternalServerError
		reportCache.ScanReports[scanRequest.WorkloadID] = report
		reportCache.Unlock()
		log.WithFields(log.Fields{"error": err}).Error("Error establishing grpc connection to controller")
		concurrentJobs.Decrement()
		return
	}

	Image := fmt.Sprintf("%s/%s:%s",
		scanRequest.Registry.URL,
		scanRequest.Artifact.Repository,
		scanRequest.Artifact.Tag)

	reg, repo, tag, err := scanUtils.ParseImageName(Image)
	if err != nil {
		reportCache.Lock()
		report := reportCache.ScanReports[scanRequest.WorkloadID]
		report.Status = http.StatusBadRequest
		reportCache.ScanReports[scanRequest.WorkloadID] = report
		reportCache.Unlock()
		log.WithFields(log.Fields{"error": err, "image": Image}).Error("Failed to parse image name")
		concurrentJobs.Decrement()
		return
	}

	if tag == "" {
		tag = scanRequest.Artifact.Digest
	}

	request := share.AdapterScanImageRequest{
		Registry:   reg,
		Repository: repo,
		Tag:        tag,
		Token:      scanRequest.Registry.Authorization,
		ScanLayers: serverConfig.ScanLayers,
	}
	ctx, cancel := context.WithTimeout(context.Background(), rpcTimeout)
	defer cancel()
	log.WithFields(log.Fields{"workloadId": scanRequest.WorkloadID, "artifact": scanRequest.Artifact, "registry": scanRequest.Registry}).Debug("Scan request forwarded to controller")
	result, err := client.ScanImage(ctx, &request)
	log.WithFields(log.Fields{"workloadId": scanRequest.WorkloadID, "artifact": scanRequest.Artifact, "registry": scanRequest.Registry}).Debug("Scan report returned by controller")
	if err != nil {
		reportCache.Lock()
		report := reportCache.ScanReports[scanRequest.WorkloadID]
		report.Status = http.StatusInternalServerError
		reportCache.ScanReports[scanRequest.WorkloadID] = report
		reportCache.Unlock()
		if status.Code(err) == codes.ResourceExhausted {
			log.WithFields(log.Fields{"error": err}).Error(
				"Scan report exceeds the gRPC message size limit; raise CLUSTER_GRPC_MAX_MSG_SIZE_MB on the controller and registry-adapter, or set SCAN_LAYERS=false to reduce the report size")
		} else {
			log.WithFields(log.Fields{"error": err}).Error("Error sending scan request")
		}
		concurrentJobs.Decrement()
		return
	}
	concurrentJobs.Decrement()
	reportCache.Lock()
	reportCache.ScanReports[scanRequest.WorkloadID] = convertRPCReportToScanReport(result)
	reportCache.Unlock()
}

// convertRPCReportToScanReport converts the rpc results from the controller into a Harbor readable format.
func convertRPCReportToScanReport(scanResult *share.ScanResult) ScanReport {
	var result ScanReport
	result.GeneratedAt = time.Now().UTC()
	result.Scanner = nvScanner

	// A non-zero error code means the scan failed (e.g. ScanErrSizeOverLimit,
	// ScanErrTimeout). Surface it as a server error so Harbor shows a failed scan
	// instead of a successful report with zero vulnerabilities.
	if scanResult.Error != share.ScanErrorCode_ScanErrNone {
		log.WithFields(log.Fields{
			"error":      scanResult.Error.String(),
			"registry":   scanResult.Registry,
			"repository": scanResult.Repository,
			"tag":        scanResult.Tag,
		}).Error("Controller returned a scan error; reporting failure to Harbor")
		result.Status = http.StatusInternalServerError
		return result
	}

	result.Status = http.StatusOK
	result.Vulnerabilities = convertVulns(scanResult.Vuls)
	if serverConfig.UseFeedBasedSeverity {
		result.Severity = computeOverallSeverity(result.Vulnerabilities)
	}
	return result
}

// convertVulns changes the controller vuln results into a Harbor readable format.
func convertVulns(controllerVulns []*share.ScanVulnerability) []Vuln {
	translatedVulns := make([]Vuln, len(controllerVulns))
	for index, rawVuln := range controllerVulns {
		var severity string
		if serverConfig.UseFeedBasedSeverity {
			score := rawVuln.GetScoreV3()
			if score == 0 {
				score = rawVuln.GetScore()
			}
			severity = mapFeedRatingToSeverity(rawVuln.FeedRating, score)
		} else {
			severity = rawVuln.Severity
		}

		vendorAttrs := map[string]interface{}{}
		if rawVuln.GetScoreV3() > 0 || rawVuln.GetVectorsV3() != "" {
			vendorAttrs["CVSS"] = map[string]interface{}{
				"cvedb": map[string]interface{}{
					"V3Score":  rawVuln.GetScoreV3(),
					"V3Vector": rawVuln.GetVectorsV3(),
				},
			}
		}
		translatedVuln := Vuln{
			ID:          rawVuln.Name,
			Pkg:         rawVuln.PackageName,
			Version:     rawVuln.PackageVersion,
			FixVersion:  rawVuln.FixedVersion,
			Severity:    severity,
			Description: rawVuln.Description,
			Links:       []string{rawVuln.Link},
			PreferredCVSS: &CVSSDetails{
				ScoreV2:  rawVuln.GetScore(),
				ScoreV3:  rawVuln.GetScoreV3(),
				VectorV2: rawVuln.GetVectors(),
				VectorV3: rawVuln.GetVectorsV3(),
			},
			CweIDs:           []string{},
			VendorAttributes: vendorAttrs,
		}
		translatedVulns[index] = translatedVuln
	}
	return translatedVulns
}

// pollMaxConcurrent returns the number of scan slots and whether that count is
// credit-based (already free, i.e. excludes in-flight scans) or legacy total
// capacity. Prefers AvailableScanCredits (aggregate free slots, respects
// --max_scanner_tasks). Falls back to MaxScanners for older controllers that
// never set AvailableScanCredits.
func pollMaxConcurrent() (availableScanners uint32, usingCredits bool, err error) {
	client, err := GetControllerServiceClient(serverConfig.ControllerIP, serverConfig.ControllerPort)
	if err != nil {
		log.WithFields(log.Fields{"error": err}).Error("Error establishing grpc connection to controller")
		return 0, false, err
	}

	scanners, err := client.GetScanners(context.Background(), &share.RPCVoid{})
	if err != nil {
		log.WithFields(log.Fields{"error": err}).Error("Error retrieving scanners from controller")
		return 0, false, err
	}
	nvScanner.Version = scanners.ScannerVersion
	log.WithFields(log.Fields{
		"scanners":          scanners.Scanners,
		"idle scanners":     scanners.IdleScanners,
		"max scanners":      scanners.MaxScanners,
		"available_credits": scanners.AvailableScanCredits,
		"scanner version":   nvScanner.Version,
	}).Debug("Scanners reported")

	if scanners.AvailableScanCredits > 0 {
		return scanners.AvailableScanCredits, true, nil
	}
	return scanners.MaxScanners, false, nil
}

// generateExpirationTime generates the timestamp that entries should be deleted after when they aren't retrieved.
func generateExpirationTime() time.Time {
	now := time.Now().UTC()
	result := now.Add(expirationTime)
	return result
}

// pruneOldEntries deletes entries that have passed their expiration timestamp.
func pruneOldEntries() {
	for {
		time.Sleep(pruneTime)
		reportCache.Lock()
		for key, value := range reportCache.ScanReports {
			if value.ExpirationTime.Before(time.Now()) {
				delete(reportCache.ScanReports, key)
				log.WithFields(log.Fields{"workloadid": key, "expires": value.ExpirationTime, "now": time.Now()}).Debug("Deleted entry due to expiration time")
			}
		}
		reportCache.Unlock()
	}
}

// mimestring generates the mimestring format
func mimestring(mimetype string, subtype string, inparams map[string]string) string {
	s := fmt.Sprintf("%s/%s", mimetype, subtype)
	if len(inparams) == 0 {
		return s
	}
	params := make([]string, 0, len(inparams))
	for k, v := range inparams {
		params = append(params, fmt.Sprintf("%s=%s", k, v))
	}
	return fmt.Sprintf("%s; %s", s, strings.Join(params, ";"))
}

// scanResult returns the scan report with the matching id when requested.
func scanResult(w http.ResponseWriter, req *http.Request) {
	log.WithFields(log.Fields{"URL": req.URL.String()}).Debug()
	defer req.Body.Close()

	id := getIDFromReportRequest(req.URL.String())
	id = strings.Split(id, "/")[0]
	reportCache.Lock()
	if val, ok := reportCache.ScanReports[id]; ok {
		log.WithFields(log.Fields{"id": id}).Debug("Entry found for scan report")
		switch status := reportCache.ScanReports[id].Status; status {
		case http.StatusFound:
			log.WithFields(log.Fields{"id": id}).Debug("Result not ready yet for scan report")
			w.Header().Add("Location", req.URL.String())
			w.Header().Add("Refresh-After", reportCheckTime)
			w.WriteHeader(http.StatusFound)
		case http.StatusOK:
			err := json.NewEncoder(w).Encode(val)
			if err != nil {
				log.WithFields(log.Fields{"error": err}).Error("json encoder error")
				w.WriteHeader(http.StatusInternalServerError)
			}
			log.WithFields(log.Fields{"id": id}).Debug("Scan report sent to Harbor")
			delete(reportCache.ScanReports, id)
		case http.StatusInternalServerError:
			log.WithFields(log.Fields{"id": id}).Debug("returned http 500 for workload id")
			w.WriteHeader(http.StatusInternalServerError)
			delete(reportCache.ScanReports, id)
		default:
			w.Header().Add("Location", req.URL.String())
			w.WriteHeader(val.Status)
		}
	} else {
		w.Header().Add("Location", req.URL.String())
		log.WithFields(log.Fields{"id": id}).Debug("Entry not found for scan report")
		w.WriteHeader(http.StatusNotFound)
	}
	reportCache.Unlock()
}

// getIDFromReportRequest separates the report ID from the URL.
func getIDFromReportRequest(fullURL string) string {
	splitURL := strings.Split(fullURL, scanReportURL)
	result := splitURL[len(splitURL)-1]
	result = strings.Replace(result, reportSuffixURL, "", 1)
	return result
}
