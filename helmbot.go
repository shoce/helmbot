/*
:1260 :1730 :870 :929 :1253
conflict S3NewRequest Aton %v
TODO
LocalValues INSTALLING drlatestyaml(
local.values.yaml AllowedHours
AtonList LocalValues yaml. Marshal
DEBUG repo helm chart 
ChartVersionPrefix
drlatestyaml hrclient
registry.NewClient installstatus
ImagesValues diff term signal Wait
ChartAuth GetValues func perr( VERBOSE
chartauthuser DEBUG GetValues 
Sleep time.Sleep DeleteValuesYss
stamp Mkdir tglog( if ! HelmUninstall
fmttime UninstallBeforeUpdate new
LocalValues
*/
/*
GoGet
GoBuildNull
GoFixDiff
go run ./buildgo/*.go
*/

package main

import (
	"bytes"
	"crypto/hmac"
//	"crypto/sha1"
	"crypto/sha256"
//	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/ioutil"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	
	_ "time/tzdata"
	textcases "golang.org/x/text/cases"
	textlanguage "golang.org/x/text/language"
	yaml "github.com/goccy/go-yaml"
	semver "github.com/Masterminds/semver/v3"
	dregistry "github.com/rusenask/docker-registry-client/registry"
	tg "github.com/shoce/tg"
	yssclient "github.com/shoce/yss/client"
	
	helmaction "helm.sh/helm/v4/pkg/action"
	helmchart "helm.sh/helm/v4/pkg/chart"
	helmchartv2 "helm.sh/helm/v4/pkg/chart/v2"
	helmchartv2loader "helm.sh/helm/v4/pkg/chart/v2/loader"
	helmchartutil "helm.sh/helm/v4/pkg/chart/common/util"
	helmcli "helm.sh/helm/v4/pkg/cli"
	helmdownloader "helm.sh/helm/v4/pkg/downloader"
	helmgetter "helm.sh/helm/v4/pkg/getter"
	helmkube "helm.sh/helm/v4/pkg/kube"
	helmregistry "helm.sh/helm/v4/pkg/registry"
	helmrelease "helm.sh/helm/v4/pkg/release"
	helmrepo "helm.sh/helm/v4/pkg/repo/v1"
)

const (
	SP = " "
	SPAC = "    "
	TAB = "\t"
	NL = "\n"
	CR = "\r"

	ListenAddrDefault       = ":80"
	HealthListenAddrDefault = ":81"

	UpdateHashIdReString = "#([-a-z0-9]+)#([-a-z0-9]+)#([a-z0-9]+)$"
	HashLength = 12
	PackagesSleepDuration = 2 * time.Second
	ConfigLocalFilename = "helmbot.config.local.yaml"
	TgApiUrlDef = "https://api.telegram.org"
	HttpTimeoutDef = 2 * time.Second
)

var (
	VERBOSE bool
	DEBUG bool
	VERSION string
	HOSTNAME string
	ServerPackagesUpdateLastRun time.Time
	ServerHostname string

	ConfigDir string
	ConfigFilename string
	HostConfigFilename string
	PackagesUpgradeInterval time.Duration

	YssClient yssclient.YssClient

	ValuesS3Url string
	ValuesS3User string
	ValuesS3Pass string
	ValuesS3UrlHost string
	ValuesS3UrlPath string

	ConfigLocal HelmbotConfig
	Config HelmbotConfig
	Packages []PackageConfig

	ListenAddr string

	TgApiUrl string = TgApiUrlDef
	TgToken string
	TgBotUserId int64
	TgWebhookHost string
	TgWebhookUrl string
	TgWebhookToken string
	TgWebhookMaxConnections int64 = 1
	TgAdminMention string

	TgChatIds []int64
	TgBossUserIds []int64
	TgParseMode = "MarkdownV2"
	TgDisableNotification = false

	UpdateHashIdRe *regexp.Regexp
	
	ChanSigTerm chan os.Signal

	FALSE = false

	F = fmt.Sprintf
	FI = strconv.FormatInt
	EF = fmt.Errorf
	pout = fmt.Print
	exit = os.Exit
	args = os.Args[1:]
)

type ServerConfig struct {
	ServerHostname string `yaml:"ServerHostname"`
	EnvName string `yaml:"EnvName"`
	Namespace string `yaml:"Namespace,omitempty"`
	AlwaysForceNow *bool `yaml:"AlwaysForceNow,omitempty"`
	UpdateInterval *string `yaml:"UpdateInterval,omitempty"`
	UpdateDelay    *string `yaml:"UpdateDelay,omitempty"`
	UpdateIntervalDuration time.Duration
	UpdateDelayDuration    time.Duration
	TgChatId *int64  `yaml:"TgChatId,omitempty"`
	TgMentions *string `yaml:"TgMentions,omitempty"`
	Packages []PackageConfig `yaml:"Packages"`
	
	Timezone *string `yaml:"Timezone,omitempty"`
	AllowedHours *string `yaml:"AllowedHours,omitempty"`
	TimezoneLocation *time.Location
	AllowedHoursList []string
	GlobalValuesEnable *bool `yaml:"GlobalValuesEnable"`
	DryRun *bool `yaml:"DryRun,omitempty"`
}

type ChartAuthItem struct {
	AddressPrefix string `yaml:"AddressPrefix"`
	User string `yaml:"User"`
	Pass string `yaml:"Pass"`
}

type DrLatestYamlItem struct {
	KeyPrefix        string `yaml:"KeyPrefix"`
	KeyPrefixReplace string `yaml:"KeyPrefixReplace"`
	RegistryUsername string `yaml:"RegistryUsername"`
	RegistryPassword string `yaml:"RegistryPassword"`
}

type HelmbotConfig struct {
	ChartAuth []ChartAuthItem `yaml:"ChartAuth"`
	DrLatestYaml []DrLatestYamlItem `yaml:"DrLatestYaml"`
	Servers []ServerConfig `yaml:"Servers"`
}

type PackageConfig struct {
	ServerHostname *string `yaml:"ServerHostname,omitempty"`
	Name string `yaml:"Name"`
	ChartName string `yaml:"ChartName"`
	EnvName string `yaml:"EnvName"`
	Namespace string `yaml:"Namespace,omitempty"`
	DryRun *bool `yaml:"DryRun,omitempty"`
	Uninstall bool `yaml:"Uninstall,omitempty"`
	UninstallBeforeUpdate []string `yaml:"UninstallBeforeUpdate,flow,omitempty"`

	ChartVersion string `yaml:"ChartVersion"`
	ChartVersionPrefix string `yaml:"ChartVersionPrefix"`
	ChartVersionKey string `yaml:"ChartVersionKey"`
	ChartLocalFilename string `yaml:"ChartLocalFilename"`
	ChartAddress string `yaml:"ChartAddress"`
	ChartAuth struct {
		User string `yaml:"User"`
		Pass string `yaml:"Pass"`
	} `yaml:"ChartAuth"`
	ChartRepo struct {
		Address string `yaml:"Address"`
		User string `yaml:"User"`
		Pass string `yaml:"Pass"`
	} `yaml:"ChartRepo"`

	TgChatId *int64  `yaml:"TgChatId,omitempty"`
	TgMentions *string `yaml:"TgMentions,omitempty"`

	AlwaysForceNow *bool `yaml:"AlwaysForceNow,omitempty"`
	ForceNow bool  `yaml:"ForceNow"`
	NoWaitResources bool `yaml:"NoWaitResources"`
	UpdateInterval *string `yaml:"UpdateInterval,omitempty"`
	UpdateDelay *string `yaml:"UpdateDelay,omitempty"`
	Timezone *string `yaml:"Timezone,omitempty"`
	TimezoneLocation *time.Location
	AllowedHoursList []string
	AllowedHours *string `yaml:"AllowedHours,omitempty"`
	UpdateIntervalDuration time.Duration
	UpdateDelayDuration time.Duration
	UpdateTimestamp time.Time
	
	GlobalValuesEnable *bool `yaml:"GlobalValuesEnable"`
	
	GlobalValuesText string
	ValuesText string
	EnvValuesText string
	LocalValuesText string
	ImagesValuesText string
	
	GlobalValues map[string]interface{}
	Values map[string]interface{}
	EnvValues map[string]interface{}
	ImagesValuesList []map[string]interface{}
	ImagesValues map[string]interface{}
	LocalValues map[string]interface{} `yaml:"LocalValues,omitempty"`
	
	ValuesHash string
}

func (p *PackageConfig) FullName() string {
	return F("%s.%s", p.ChartName, p.EnvName)
}

func (p *PackageConfig) GlobalValuesFilename() string {
	return "global.values.yaml"
}
func (p *PackageConfig) ValuesFilename() string {
	return F("%s.values.yaml", p.ChartName)
}
func (p *PackageConfig) EnvValuesFilename() string {
	return F("%s.values.yaml", p.FullName())
}
func (p *PackageConfig) ImagesValuesFilename() string {
	return F("%s.images.values.yaml", p.FullName())
}
func (p *PackageConfig) LocalValuesFilename() string {
	return "local.values.yaml"
}

func (p *PackageConfig) ValuesReportedHashFilename() string {
	return F("%s.values.reported.hash.text", p.FullName())
}
func (p *PackageConfig) ValuesDeployedHashFilename() string {
	return F("%s.values.deployed.hash.text", p.FullName())
}
func (p *PackageConfig) ValuesPermitHashFilename() string {
	return F("%s.values.permit.hash.text", p.FullName())
}

func (p *PackageConfig) PausedFilename() string {
	return F("%s.paused", p.FullName())
}
func (p *PackageConfig) UpdateTimestampFilename() string {
	return F("%s.update.timestamp", p.FullName())
}

func (p *PackageConfig) HashId() string {
	return F("#%s#%s#%s", p.ChartName, p.EnvName, p.ValuesHash)
}

func (p *PackageConfig) WriteValues(subdir string) error {
	pkgdir := filepath.Join(ConfigDir, p.FullName(), subdir)
	if err := os.RemoveAll(pkgdir); err!=nil {
		return EF("RemoveAll %w", err)
	}
	if err := os.MkdirAll(pkgdir, 0700); err!=nil {
		return EF("MkdirAll %w", err)
	}
	if p.LocalValues==nil {
		if *p.GlobalValuesEnable {
			if err := PutValuesTextFile(filepath.Join(p.FullName(), subdir, p.GlobalValuesFilename()), p.GlobalValuesText); err!=nil {
				return EF("PutValuesTextFile %w", err)
			}
		}
		if err := PutValuesTextFile(filepath.Join(p.FullName(), subdir, p.ValuesFilename()), p.ValuesText); err!=nil {
			return EF("PutValuesTextFile %w", err)
		}
		if err := PutValuesTextFile(filepath.Join(p.FullName(), subdir, p.EnvValuesFilename()), p.EnvValuesText); err!=nil {
			return EF("PutValuesTextFile %w", err)
		}
	} else {
		if err := PutValuesTextFile(filepath.Join(p.FullName(), subdir, "local.values.yaml"), p.LocalValuesText); err!=nil {
			return EF("PutValuesTextFile %w", err)
		}
	}
	if err := PutValuesTextFile(filepath.Join(p.FullName(), subdir, p.ImagesValuesFilename()), p.ImagesValuesText); err!=nil {
		return EF("PutValuesTextFile %w", err)
	}
	return nil
}

func CheckChanSigTerm() {
	//perr("DEBUG checking term signal channel")
	select {
	case <-ChanSigTerm:
		perr("RECEIVED TERM SIGNAL")
		perr("SHUTTING DOWN")
		exit(0)
	default:
	}
}

func SleepCheckChanSigTerm(dur time.Duration) {
	var d time.Duration
	for {
		if dur < time.Second { d = dur } else { d = time.Second }
		time.Sleep(d)
		dur -= d
		CheckChanSigTerm()
		if dur==0 { return }
	}
}

func Webhook(w http.ResponseWriter, r *http.Request) {
	var err error
	var tgerr error
	if TgWebhookToken!="" && r.Header.Get("X-Telegram-Bot-Api-Secret-Token") != TgWebhookToken {
		perr(F("WARNING webhook request with invalid X-Telegram-Bot-Api-Secret-Token header"))
		w.WriteHeader(http.StatusOK)
		return
	}
	var rbody []byte
	rbody, err = io.ReadAll(r.Body)
	if err!=nil {
		perr(F("ERROR webhook io.ReadAll r.Body %v", err))
		w.WriteHeader(http.StatusOK)
		return
	}
	perr(F(
		"DEBUG webhook request method [%s] url [%s] contenttype [%s] data [%s]", 
		AtonString(r.Method), 
		AtonString(r.URL.String()), 
		AtonString(r.Header.Get("Content-Type")), 
		AtonString(string(rbody)),
	))
	var reqheaders []string
	// https://pkg.go.dev/http#Request.Header
	for hk, hvv := range r.Header {
		for _, hv := range hvv {
			reqheaders = append(reqheaders, F("%s[%s]", hk, hv))
		}
	}
	slices.SortFunc(reqheaders, strings.Compare)
	perr(F("DEBUG webhook request headers {%s}", strings.Join(reqheaders, "")))
	w.WriteHeader(http.StatusOK)
	var rupdate tg.Update
	err = json.NewDecoder(bytes.NewBuffer(rbody)).Decode(&rupdate)
	if err!=nil {
		perr(F("ERROR webhook json.Decoder.Decode %v", err))
		return
	}
	if rupdate.ChannelPost.MessageId!=0 {
		rupdate.Message = rupdate.ChannelPost
	}
	perr(F("DEBUG webhook TgUpdate %+v", rupdate))
	if ! slices.Contains(TgChatIds, rupdate.Message.Chat.Id) {
		perr(F("DEBUG webhook reply to message chat id not valid"))
		return
	}
	perr(F("DEBUG webhook reply to message chat id valid"))
	if rupdate.Message.ReplyToMessage==nil || (rupdate.Message.ReplyToMessage.From.Id != TgBotUserId && ! slices.Contains(TgChatIds, rupdate.Message.ReplyToMessage.SenderChat.Id)) {
		perr(F("DEBUG webhook reply to message user id not valid"))
		return
	}
	perr(F("DEBUG webhook reply to message user id valid"))
	UpdateHashIdSubmatch := UpdateHashIdRe.FindStringSubmatch(rupdate.Message.ReplyToMessage.Text)
	if len(UpdateHashIdSubmatch)==0 {
		perr(F("DEBUG webhook reply to message text not valid"))
		return
	}
	perr(F("DEBUG webhook reply to message text valid"))
	if ! slices.Contains(TgChatIds, rupdate.Message.Chat.Id) {
		perr(F("DEBUG webhook message chat id not valid"))
		return
	}
	perr(F("DEBUG webhook message chat id valid"))
	msgtext := strings.TrimSpace(rupdate.Message.Text)
	if msgtext != "NOW" {
		perr(F("DEBUG webhook message text not valid"))
		return
	}
	perr(F("DEBUG webhook message text valid"))
	UpdateHashId := UpdateHashIdSubmatch[0]
	UpdateChartName := UpdateHashIdSubmatch[1]
	UpdateEnvName := UpdateHashIdSubmatch[2]
	UpdateValuesHash := UpdateHashIdSubmatch[3]
	perr(F("INFO webhook update hash id [%s]", UpdateHashId))
	perr(F("INFO webhook update helm name [%s]", UpdateChartName))
	perr(F("INFO webhook update env name [%s]", UpdateEnvName))
	perr(F("INFO webhook update values hash [%s]", UpdateValuesHash))
	p := PackageConfig{ChartName: UpdateChartName, EnvName: UpdateEnvName}
	if ! slices.Contains(TgBossUserIds, rupdate.Message.From.Id) && ! slices.Contains(TgChatIds, rupdate.Message.ReplyToMessage.SenderChat.Id) {
		perr(F("DEBUG webhook message user id not valid"))
		if _, tgerr = tglog(
			tg.Bold(tg.Esc(tg.F("Your request to force update %s-%s is NOT accepted.", p.ChartName, p.EnvName)))+NL+NL+tg.Esc("Check helmbot TgBossUserIds config value."),
			rupdate.Message.Chat.Id, rupdate.Message.MessageId, 0,
		); tgerr!=nil {
			perr(F("ERROR webhook tglog %v", tgerr))
		}
		return
	}
	perr(F("DEBUG webhook message user id valid"))
	perr(F("DEBUG webhook update hash id submatch %+v", UpdateHashIdSubmatch))
	var ValuesDeployedHash string
	err = GetValuesText(p.ValuesDeployedHashFilename(), &ValuesDeployedHash, true)
	if err!=nil {
		perr(F("ERROR webhook [%s] could not be read %v", p.ValuesDeployedHashFilename(), err))
		if _, tgerr = tglog(
			tg.Bold(tg.Esc("INTERNAL ERROR"))+NL+
				tg.Esc(TgAdminMention),
			rupdate.Message.Chat.Id, rupdate.Message.MessageId, 0,
		); tgerr!=nil {
			perr(F("ERROR webhook tglog %v", tgerr))
		}
		return
	}
	perr(F("DEBUG webhook deployed values hash %s", ValuesDeployedHash))
	if UpdateValuesHash == ValuesDeployedHash {
		perr(F("DEBUG webhook latest and deployed values hashes match"))
		if _, tgerr = tglog(
			tg.Bold(tg.Esc("THIS UPDATE IS ALREADY DEPLOYED")),
			rupdate.Message.Chat.Id, rupdate.Message.MessageId, 0,
		); tgerr!=nil {
			perr(F("ERROR webhook tglog %v", tgerr))
		}
		return
	}
	var ValuesReportedHash string
	err = GetValuesText(p.ValuesReportedHashFilename(), &ValuesReportedHash, true)
	if err!=nil {
		perr(F("ERROR webhook [%s] could not be read %v", p.ValuesReportedHashFilename(), err))
		if _, tgerr = tglog(
			tg.Bold(tg.Esc("INTERNAL ERROR"))+NL+
				tg.Esc(TgAdminMention),
			rupdate.Message.Chat.Id, rupdate.Message.MessageId, 0,
		); tgerr!=nil {
			perr(F("ERROR webhook tglog %v", tgerr))
		}
		return
	}
	perr(F("DEBUG webhook reported values hash [%s]", ValuesReportedHash))
	if UpdateValuesHash != ValuesReportedHash {
		perr(F("DEBUG webhook latest and reported values hashes mismatch"))
		if _, tgerr = tglog(
			tg.Bold(tg.Esc("THIS IS NOT THE LAST AVAILABLE UPDATE"))+NL+NL+tg.Esc("Only the last available update can be forced."),
			rupdate.Message.Chat.Id, rupdate.Message.MessageId, 0,
		); tgerr!=nil {
			perr(F("ERROR webhook tglog %v", tgerr))
		}
		return
	}
	perr(F("DEBUG webhook latest and reported values hashes match"))
	perr(F("DEBUG webhook all checks passed"))
	perr(F("DEBUG webhook creating [%s] file", p.ValuesPermitHashFilename()))
	err = PutValuesText(p.ValuesPermitHashFilename(), UpdateValuesHash)
	if err!=nil {
		perr(F("ERROR webhook [%s] could not be written %v", p.ValuesPermitHashFilename(), err))
		if _, tgerr = tglog(
			tg.Bold(tg.Esc("INTERNAL ERROR"))+NL+
				tg.Esc(TgAdminMention),
			rupdate.Message.Chat.Id, rupdate.Message.MessageId, 0,
		); tgerr!=nil {
			perr(F("ERROR webhook tglog %v", tgerr))
		}
		return
	}
	perr(F("DEBUG webhook created [%s] file", p.ValuesPermitHashFilename()))
	_, tgerr = tglog(
		tg.Bold(tg.Esc("FORCE UPDATE NOW IS ACCEPTED"))+
			NL+NL+
			tg.Esc("THIS UPDATE WILL START IN FEW MINUTES")+
			NL+NL+
			tg.Code(UpdateHashId),
		rupdate.Message.Chat.Id, rupdate.Message.MessageId, 0,
	)
	if tgerr!=nil {
		perr(F("ERROR webhook tglog %v", tgerr))
	}
	perr(F("DEBUG webhook finished [%s]", UpdateHashId))
}

func ServerPackagesUpdate() (err error) {
	
	err = GetValuesTextFile("paused", nil, false)
	if err==nil {
		// paused packages update - return with no error
		perr(F("packages update paused"))
		return nil
	}
	
	if ConfigFilename!="" {
		err = GetValues(ConfigFilename, nil, &Config)
		perr(F("DEBUG GetValues [%s] err {%v}", ConfigFilename, err))
		if err!=nil { return err }
	}
	
	if HostConfigFilename!="" {
		err = GetValues(HostConfigFilename, nil, &Config)
		perr(F("DEBUG GetValues [%s] err {%v}", HostConfigFilename, err))
		if err!=nil { return err }
	}
	
	err = GetValuesFile(ConfigLocalFilename, nil, &ConfigLocal)
	perr(F("DEBUG GetValues [%s] err {%v}", ConfigLocalFilename, err))
	
	for _, d := range ConfigLocal.DrLatestYaml {
		Config.DrLatestYaml = append(Config.DrLatestYaml, d)
	}
	for _, s := range ConfigLocal.Servers {
		Config.Servers = append(Config.Servers, s)
	}
	
	//perr(F("DEBUG packages Config %+v", Config))
	
	Packages, err = ProcessServersPackages(Config.Servers)
	if err!=nil {
		perr(F("packages ERROR ProcessServersPackages %v", err))
		return err
	}

	var pkgss string
	for _, pa := range Packages {
		pkgss += "{" + F(
			"Name[%s]EnvName[%s]Namespace[%s]", 
			AtonString(pa.Name), 
			AtonString(pa.EnvName), 
			AtonString(pa.Namespace),
		) + "}" + SP
	}
	perr(F("DEBUG Packages (%s)", pkgss))
	
	// INSTALLED RELEASES
	
	// https://pkg.go.dev/helm.sh/helm/v4/pkg/cli
	helmenvsettings := helmcli.New()
	helmactioncfg := helmaction.NewConfiguration(
		helmaction.ConfigurationSetLogger(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug})),
	)
	err = helmactioncfg.Init(helmenvsettings.RESTClientGetter(), "", "")
	if err!=nil { return err }
	installedreleases, err := helmaction.NewList(helmactioncfg).Run()
	if err!=nil { return err }
	
	for _, ir := range installedreleases {
		ira, err := helmrelease.NewAccessor(ir)
		if err!=nil {
			perr(F("ERROR release NewAccessor %v", err))
			continue
		}
		iraca, err := helmchart.NewAccessor(ira.Chart())
		if err!=nil {
			perr(F("ERROR release chart NewAccessor %v", err))
			continue
		}
		irachartversion, _ := iraca.MetadataAsMap()["version"].(string)
		perr(F(
			"DEBUG release Name[%s] Namespace[%s] Status[%s] Revision[%d] Version[%s]",
			ira.Name(), ira.Namespace(), ira.Status(), ira.Version(), irachartversion,
		))
	}
	
	for _, p := range Packages {

		err = GetValuesText(p.PausedFilename(), nil, false)
		if err==nil {
			// paused package update - skip with no error
			p.perr(F("DEBUG update paused"))
			continue
		}

		helmenvsettings := helmcli.New()
		helmenvsettings.SetNamespace(p.Namespace)
		helmactioncfg := helmaction.NewConfiguration(
			helmaction.ConfigurationSetLogger(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelDebug})),
		)
		err = helmactioncfg.Init(helmenvsettings.RESTClientGetter(), p.Namespace, "")
		if err!=nil { return err }

		isinstalled := false
		for _, r := range installedreleases {
			ra, err := helmrelease.NewAccessor(r)
			if err!=nil { return err }
			if ra.Name() == p.Name && ra.Namespace() == p.Namespace {
				isinstalled = true
			}
		}
		if isinstalled {
			p.perr(F("DEBUG release [%s]/[%s] is already installed", p.Namespace,  p.Name))
		} else {
			p.perr(F("DEBUG release [%s]/[%s] is not installed", p.Namespace,  p.Name))
		}

		var tgmsg string
		var tgmsgid int64
		var tgerr error

		if p.Uninstall && isinstalled {
			p.perr(F("DEBUG Uninstall<true> release is installed"))
			tgmsg = tg.Bold(tg.Esc(tg.F("%s %s UNINSTALL", strings.ToUpper(p.ChartName), strings.ToUpper(p.EnvName)))) + NL
			tgmsg += tg.Code("["+ServerHostname+"]") + NL + NL
			tgmsg += tg.Bold("STARTED") + NL + NL
			if tgmsgid, tgerr = p.tglog(tgmsg, 0, tgmsgid); tgerr!=nil {
				p.perr(F("ERROR tglog %v", tgerr))
			}
			// https://pkg.go.dev/helm.sh/helm/v4/pkg/action#Uninstall
			HelmUninstall := helmaction.NewUninstall(helmactioncfg)
			HelmUninstall.DryRun = *p.DryRun
			HelmUninstall.WaitStrategy = helmkube.StatusWatcherStrategy
			if p.NoWaitResources { HelmUninstall.WaitStrategy = helmkube.HookOnlyStrategy }
			HelmUninstall.IgnoreNotFound = true
			HelmUninstall.KeepHistory = true
			resp, err := HelmUninstall.Run(p.Name)
			if err!=nil {
				p.perr(F("ERROR uninstall release %v", err))
			}
			p.perr(F("INFO uninstalled release info [-"+NL+"%s"+NL+"-]", resp.Info))
			tgmsg += tg.Pre(resp.Info) + NL + NL
			if tgmsgid, tgerr = p.tglog(tgmsg, 0, tgmsgid); tgerr!=nil {
				p.perr(F("ERROR tglog %v", tgerr))
			}
			continue
		} else if p.Uninstall {
			p.perr(F("DEBUG Uninstall<true> release is not installed"))
			continue
		}

		//
		// READ PERMIT HASH
		//

		var PermitHash string
		err = GetValuesText(p.ValuesPermitHashFilename(), &PermitHash, true)
		if err!=nil {
			p.perr(F("ERROR GetValuesText %v", err))
		}
		
		updatetimestampfilepath := filepath.Join(ConfigDir, p.UpdateTimestampFilename())
		if YssClient.Url=="" {
			if fstat, err := os.Stat(updatetimestampfilepath); err==nil {
				p.UpdateTimestamp = fstat.ModTime()
			}
		} else {
			hh, err := YssClient.Head(p.UpdateTimestampFilename())
			if err!=nil {
				p.perr(F("ERROR YssClient.Head [%s] %v", p.UpdateTimestampFilename(), err))
				p.UpdateTimestamp = time.Time{}
			} else {
				p.UpdateTimestamp, err = time.Parse(time.RFC1123, hh.Get("Date"))
				if err!=nil {
					p.perr(F("ERROR YssClient.Head [%s] time.Parse [%s] %v", p.UpdateTimestampFilename(), hh.Get("Date"), err))
					p.UpdateTimestamp = time.Time{}
				}
			}
		}
		
		// TODO check values for updates more often but not images.values
		
		if PermitHash=="" {
			if d := time.Now().Sub(p.UpdateTimestamp).Truncate(time.Second); d < p.UpdateIntervalDuration {
				p.perr(F("DEBUG <%s> until next update", p.UpdateIntervalDuration-d))
				continue
			}
		}
		
		timenow := time.Now()
		timenowhour := F("%02d", timenow.In(p.TimezoneLocation).Hour())
		
		p.perr(F(
		"DEBUG Namespace[%s] DryRun<%t> AlwaysForceNow<%t> AllowedHours(%s) Timezone[%s] TimeNowHour[%s] UpdateInterval<%s> ChartVersion[%s] ChartVersionPrefix[%s] NoWaitResources<%t>",
		p.Namespace, *p.DryRun, *p.AlwaysForceNow, p.AllowedHoursList, *p.Timezone, timenowhour, p.UpdateIntervalDuration, p.ChartVersion, p.ChartVersionPrefix, p.NoWaitResources,
		))
		
		//p.perr(F("DEBUG config %+v", p))
		p.perr(F("DEBUG repo.address[%s] chartaddress[%s] chartlocalfilename[%s]", p.ChartRepo.Address, p.ChartAddress, p.ChartLocalFilename))
		
		//
		// READ LATEST VALUES
		//
		
		if p.LocalValues==nil {
			if *p.GlobalValuesEnable {
				err = GetValues(p.GlobalValuesFilename(), &p.GlobalValuesText, &p.GlobalValues)
				if err!=nil { return err }
			}
			err = GetValues(p.ValuesFilename(), &p.ValuesText, &p.Values)
			if err!=nil { return err }
			err = GetValues(p.EnvValuesFilename(), &p.EnvValuesText, &p.EnvValues)
			if err!=nil { return err }
		}
		
		//
		// FETCH CHART INFO
		//
		
		var chartname, chartversion string
		var chartpath string
		var chartfull *helmchartv2.Chart
		
		chartdownloader := helmdownloader.ChartDownloader{Getters: helmgetter.All(helmenvsettings)}
		p.perr(F("DEBUG chartdownloader RepositoryCache[%s] ContentCache[%s]", chartdownloader.RepositoryCache, chartdownloader.ContentCache))
		hrclient, err := helmregistry.NewClient(helmregistry.ClientOptDebug(false))
		if err!=nil { return EF("helmregistry.NewClient %w", err) }
		chartdownloader.RegistryClient = hrclient
		if chartdownloader.ContentCache=="" {
			chartdownloader.ContentCache = filepath.Join(ConfigDir, "helmbot.content-cache")
		}
		p.perr(F("DEBUG chartdownloader RepositoryCache[%s] ContentCache[%s]", chartdownloader.RepositoryCache, chartdownloader.ContentCache))
		chartdownloader.Options = append(chartdownloader.Options, helmgetter.WithUserAgent("helmbot"))
		if p.ChartRepo.Address!="" && p.ChartRepo.User!="" {
			chartdownloader.Options = append(chartdownloader.Options, helmgetter.WithBasicAuth(p.ChartRepo.User, p.ChartRepo.Pass))
		}
		
		if p.ChartRepo.Address!="" {
			
			chartrepo, err := helmrepo.NewChartRepository(
				&helmrepo.Entry{
					Name: F("helm.%s.%s", p.ChartName, p.EnvName),
					URL: p.ChartRepo.Address,
					Username: p.ChartRepo.User,
					Password: p.ChartRepo.Pass,
					InsecureSkipTLSVerify: false,
					PassCredentialsAll: false,
				},
				helmgetter.All(helmenvsettings),
			)
			if err!=nil {
				return EF("NewChartRepository %w", err)
			}
			
			indexfilepath, err := chartrepo.DownloadIndexFile()
			if err!=nil { return EF("DownloadIndexFile %w", err) }
			//p.perr(F("DEBUG chart repo index file path %s", indexfilepath))
			// TODO store chart repo indexes in /opt/helmbot/, not at /root/.cache/helm/
			
			idx, err := helmrepo.LoadIndexFile(indexfilepath)
			if err!=nil { return EF("LoadIndexFile %w", err) }
			
			// https://pkg.go.dev/helm.sh/helm/v4/pkg/repo#ChartVersion
			var repochartversion *helmrepo.ChartVersion
			for repochartname, repochartversions := range idx.Entries {
				if repochartname != p.ChartName { continue }
				if len(repochartversions)==0 {
					return EF("chart repo index [%s] no chart versions", indexfilepath)
				}
				sort.Sort(sort.Reverse(repochartversions))
				var vv []string
				for _, v := range repochartversions {
					vv = append(vv, "["+v.Version+"]")
				}
				p.perr(F("DEBUG helm chart repo versions ( %s )", strings.Join(vv, SP)))
				
				if p.ChartVersion!="" {
					p.perr(F("DEBUG ChartVersion %s", p.ChartVersion))
					for _, v := range repochartversions {
						if v.Version == p.ChartVersion {
							p.perr(F("DEBUG ChartVersion [%s] found in repo", p.ChartVersion))
							repochartversion = v
							break
						}
					}
				} else if p.ChartVersionPrefix!="" {
					p.perr(F("DEBUG ChartVersionPrefix [%s]", p.ChartVersionPrefix))
					for _, v := range repochartversions {
						if strings.HasPrefix(v.Version, p.ChartVersionPrefix) {
							p.perr(F("DEBUG chart version [%s] found in repo", v.Version))
							repochartversion = v
							break
						}
					}
				} else {
					repochartversion = repochartversions[0]
				}
			}
			
			if repochartversion==nil {
				return EF("packages chart [%s] repo index no chart version found", p.ChartName)
			}
			
			chartname = repochartversion.Name
			chartversion = repochartversion.Version
			chartpath = filepath.Join(ConfigDir, F("%s-%s.tgz", chartname, chartversion))
			p.perr(F("DEBUG local chartpath [%s] exists <%t>", chartpath, fileExists(chartpath)))
			
			if ! fileExists(chartpath) {
				if len(repochartversion.URLs) == 0 {
					return EF("packages chart %s: no chart urls", p.ChartName)
				}
				charturl, err := helmrepo.ResolveReferenceURL(p.ChartRepo.Address, repochartversion.URLs[0])
				if err!=nil {
					return err
				}
				chartpath, _, err = chartdownloader.DownloadTo(charturl, chartversion, ConfigDir)
				if err!=nil { return EF("chartdownloader DownloadTo [%s] %w", charturl, err) }
			}
			
		} else if p.ChartAddress!="" {
			
			chartauthuser := p.ChartAuth.User
			chartauthpass := p.ChartAuth.Pass
			if chartauthuser=="" && chartauthpass=="" {
				for _, ca := range Config.ChartAuth {
					if ca.AddressPrefix!="" && strings.HasPrefix(p.ChartAddress, ca.AddressPrefix) {
						p.perr(F("DEBUG ChartAddress [%s] matches prefix [%s]", p.ChartAddress, ca.AddressPrefix))
						chartauthuser = ca.User
						chartauthpass = ca.Pass
						break
					}
				}
			}
			p.perr(F("DEBUG chartauthuser[%s] chartauthpass[%s]", chartauthuser, chartauthpass))
			if chartauthuser!="" {
				if charturl, err := url.Parse(p.ChartAddress); err!=nil {
					p.perr(F("ERROR url.Parse %+v", err))
				} else {
					err := hrclient.Login(charturl.Host, helmregistry.LoginOptBasicAuth(chartauthuser, chartauthpass))
					if err!=nil { p.perr(F("ERROR hrclient.Login %+v", err)) }
				}
			}
			chartaddress := p.ChartAddress
			chartaddress = strings.TrimPrefix(chartaddress, "https://")
			chartaddress = strings.TrimPrefix(chartaddress, "oci://")
			tags, err := hrclient.Tags(chartaddress)
			if err!=nil { return EF("hrclient.Tags %v", err) }
			if len(tags) == 0 { return EF("ChartAddress [%s] empty tags list", p.ChartAddress, err) }
			// https://pkg.go.dev/sort#StringSlice
			sort.Sort(sort.Reverse(VersionSlice(tags)))
			var tagss []string
			for _, t := range tags {
				tagss = append(tagss, "["+t+"]")
			}
			p.perr(F("DEBUG helm chart versions ( %s )", strings.Join(tagss, SP)))
			
			if p.ChartVersion!="" {
				p.perr(F("DEBUG ChartVersion %s", p.ChartVersion))
				for _, v := range tags {
					if v == p.ChartVersion {
						p.perr(F("DEBUG ChartVersion [%s] found in repo", p.ChartVersion))
						chartversion = v
						break
					}
				}
			} else if p.ChartVersionPrefix!="" {
				p.perr(F("DEBUG ChartVersionPrefix [%s]", p.ChartVersionPrefix))
				for _, v := range tags {
					if strings.HasPrefix(v, p.ChartVersionPrefix) {
						p.perr(F("DEBUG chart version [%s] found in tags", v))
						chartversion = v
						break
					}
				}
			} else {
				chartversion = tags[0]
			}
			if chartversion=="" {
				return EF("packages chart [%s] tags no chart version found", p.ChartName)
			}
			
			if u, err := url.Parse(p.ChartAddress); err!=nil {
				return EF("parse ChartAddress [%s] %v", p.ChartAddress, err)
			} else {
				chartname = filepath.Base(u.Path)
				chartpath = filepath.Join(ConfigDir, F("%s-%s.tgz", chartname, chartversion))
				p.perr(F("DEBUG local chartpath [%s] exists <%t>", chartpath, fileExists(chartpath)))
			}
			if ! fileExists(chartpath) {
				chartpath, _, err = chartdownloader.DownloadTo(p.ChartAddress, chartversion, ConfigDir)
				if err!=nil { return EF("chartdownloader DownloadTo [%s] %w", p.ChartAddress, err) }
			}
			
		} else if p.ChartLocalFilename!="" {
			
			if ! strings.HasSuffix(p.ChartLocalFilename, ".tgz") {
				return EF("ChartLocalFilename [%s] is not a .tgz file", p.ChartLocalFilename)
			}
			
			if mm, err := filepath.Glob(filepath.Join(ConfigDir, p.ChartLocalFilename)); err!=nil {
				return EF("Glob ConfigDir [%s] ChartLocalFilename [%s] %v", ConfigDir, p.ChartLocalFilename, err)
			} else if len(mm) == 0 {
				return EF("Glob ConfigDir [%s] ChartLocalFilename [%s] glob no match", ConfigDir, p.ChartLocalFilename)
			} else {
				sort.Sort(sort.Reverse(sort.StringSlice(mm)))
				chartpath = mm[0]
			}
			
		} else {
			
			return EF("no ChartRepoAddress, ChartAddress, ChartLocalFilename")
			
		}
		
		// https://pkg.go.dev/helm.sh/helm/v4/pkg/chart/loader#Load
		chartfull, err = helmchartv2loader.Load(chartpath)
		if err!=nil {
			return EF("helmloader.Load [%s] %w", chartpath, err)
		} else if chartfull==nil {
			return EF("loaded chart is <nil>")
		}
		
		// https://pkg.go.dev/helm.sh/helm/v4/pkg/chart#Metadata
		chartversion = chartfull.Metadata.Version
		
		//
		// FILL IMAGES VALUES
		//
		
		p.ImagesValues[p.ChartVersionKey] = chartversion
		
		drlatestyamlhelmvalues := make(map[string]interface{})
		maps.Copy(drlatestyamlhelmvalues, chartfull.Values)
		// TODO if LocalValues.ImageTag provided then skip drlatestyaml
		if p.LocalValues==nil {
			maps.Copy(drlatestyamlhelmvalues, p.Values)
			maps.Copy(drlatestyamlhelmvalues, p.EnvValues)
		} else {
			p.perr(F("DEBUG LocalValues {%s}", AtonMap(p.LocalValues)))
			maps.Copy(drlatestyamlhelmvalues, p.LocalValues)
		}
		//p.perr(F("DEBUG drlatestyamlhelmvalues {%s}", AtonMap(drlatestyamlhelmvalues)))
		err = drlatestyaml(drlatestyamlhelmvalues, Config.DrLatestYaml, &p.ImagesValues)
		if err!=nil { return EF("drlatestyaml [%s] %w", p.Name, err) }
		p.ImagesValuesList, p.ImagesValuesText, err = ImagesValuesToList(p.ImagesValues)
		p.perr(F("DEBUG ImagesValues {%s}", AtonMap(p.ImagesValues)))

		//
		// UPDATE TIMESTAMP
		//
		
		if YssClient.Url!="" {
			err = YssClient.Put(p.UpdateTimestampFilename(), nil)
			if err!=nil {
					p.perr(F("ERROR update timestamp file [%s] %v", p.UpdateTimestampFilename(), err))
			}
		} else {
			err = os.Chtimes(updatetimestampfilepath, timenow, timenow)
			if os.IsNotExist(err) {
				if f, err := os.Create(updatetimestampfilepath); err==nil {
					f.Close()
				} else {
					p.perr(F("ERROR create timestamp file [%s] %v", updatetimestampfilepath, err))
				}
			}
		}

		//
		// LATEST VALUES HASH
		//
		
		var AllValuesText string
		if p.LocalValues==nil {
			AllValuesText = p.ValuesText + p.EnvValuesText + p.ImagesValuesText
			if *p.GlobalValuesEnable {
				AllValuesText = p.GlobalValuesText + AllValuesText
			}
		} else {
			localvaluesbb, err := yaml.MarshalWithOptions(p.LocalValues, yaml.JSON(), yaml.Flow(false))
			if err!=nil { return err }
			p.LocalValuesText = string(localvaluesbb) + NL
			AllValuesText = p.LocalValuesText + p.ImagesValuesText
		}
		p.ValuesHash = F("%x", sha256.Sum256([]byte(AllValuesText)))[:HashLength]

		//
		// READ DEPLOYED HASH
		//
		
		var ValuesDeployedHash string
		err = GetValuesText(p.ValuesDeployedHashFilename(), &ValuesDeployedHash, true)
		if err!=nil {
			p.perr(F("ERROR GetValuesText %v", err))
			continue
		}

		//
		// COMPARE LATEST HASH VS DEPLOYED HASH
		//
		
		if p.ValuesHash == ValuesDeployedHash {
			
			p.perr(F("DEBUG ValuesHash==ValuesDeployedHash"))
			SleepCheckChanSigTerm(PackagesSleepDuration)
			continue
			
		}

		//
		// READ REPORTED HASH
		//
		
		var ValuesReportedHash string
		err = GetValuesText(p.ValuesReportedHashFilename(), &ValuesReportedHash, true)
		if err!=nil {
			p.perr(F("ERROR GetValuesText %v", err))
		}
		p.perr(F("DEBUG ValuesHash [%s] ValuesReportedHash [%s] ValuesDeployedHash [%s] PermitHash [%s]", p.ValuesHash, ValuesReportedHash, ValuesDeployedHash, PermitHash))

		//
		// READ DEPLOYED VALUES
		//
		
		var DeployedGlobalValuesText string
		var DeployedValuesText string
		var DeployedEnvValuesText string
		var DeployedImagesValuesText string
		var DeployedLocalValuesText string

		if p.LocalValues==nil {
			if *p.GlobalValuesEnable {
				err = GetValuesTextFile(filepath.Join(p.FullName(), p.GlobalValuesFilename()), &DeployedGlobalValuesText, false)
				if err!=nil {
					p.perr(F("ERROR GetValuesTextFile %v", err))
				}
			}
			err = GetValuesTextFile(filepath.Join(p.FullName(), p.ValuesFilename()), &DeployedValuesText, false)
			if err!=nil {
				p.perr(F("ERROR GetValuesTextFile %v", err))
			}
			err = GetValuesTextFile(filepath.Join(p.FullName(), p.EnvValuesFilename()), &DeployedEnvValuesText, false)
			if err!=nil {
				p.perr(F("ERROR GetValuesTextFile %v", err))
			}
		}
		err = GetValuesTextFile(filepath.Join(p.FullName(), p.ImagesValuesFilename()), &DeployedImagesValuesText, false)
		if err!=nil {
			p.perr(F("ERROR GetValuesTextFile %v", err))
		}
		err = GetValuesTextFile(filepath.Join(p.FullName(), p.LocalValuesFilename()), &DeployedLocalValuesText, false)
		if err!=nil {
			p.perr(F("ERROR GetValuesTextFile %v", err))
		}

		//
		// COMPARE LATEST VS DEPLOYED
		//
		
		globalvaluesdiff := false
		valuesdiff := false
		envvaluesdiff := false
		var imagesvaluesdiffss []string
		var imagesvaluesdiff string
		localvaluesdiff := false
		
		if *p.GlobalValuesEnable && p.GlobalValuesText != DeployedGlobalValuesText {
			globalvaluesdiff = true
		}
		if p.ValuesText != DeployedValuesText {
			valuesdiff = true
		}
		if p.EnvValuesText != DeployedEnvValuesText {
			envvaluesdiff = true
		}

		if p.ImagesValuesText != DeployedImagesValuesText {
			DeployedImagesValuesMap := make(map[string]string)
			yd := yaml.NewDecoder(strings.NewReader(DeployedImagesValuesText))
			for {
				if err := yd.Decode(&DeployedImagesValuesMap); err!=nil {
					if err != io.EOF {
						return EF("yaml Decode %w", err)
					}
					break
				}
			}
			iv1, iv2 := DeployedImagesValuesMap, p.ImagesValues
			for name, v1 := range iv1 {
				if v2, ok := iv2[name]; ok {
					if v2 != v1 {
						imagesvaluesdiffss = append(imagesvaluesdiffss, F("%s: %#v=>%#v", name, v1, v2))
					}
				} else {
					imagesvaluesdiffss = append(imagesvaluesdiffss, F("-- %s: %#v", name, v1))
				}
			}
			for name, v2 := range iv2 {
				if _, ok := iv1[name]; !ok {
					imagesvaluesdiffss = append(imagesvaluesdiffss, F("++ %s: %#v", name, v2))
				}
			}
			slices.SortFunc(imagesvaluesdiffss, strings.Compare)
			imagesvaluesdiff = strings.Join(imagesvaluesdiffss, NL)
			p.perr("DEBUG ImagesValues diff [-"+NL+imagesvaluesdiff+NL+"-]")
		}

		if p.LocalValuesText != DeployedLocalValuesText {
			localvaluesdiff = true
		}

		//
		// CHECK IF DEPLOY IS ALLOWED NOW
		//

		deploynow := false
		if p.AlwaysForceNow!=nil && *p.AlwaysForceNow { deploynow = true }
		if slices.Contains(p.AllowedHoursList, timenowhour) { deploynow = true }
		if PermitHash == p.ValuesHash { deploynow = true }
		p.perr(F("DEBUG deploynow <%t>", deploynow))

		//
		// PREPARE TELEGRAM MESSAGE
		//

		tgmsg = tg.Bold(tg.Esc(tg.F("%s %s UPDATE", strings.ToUpper(p.ChartName), strings.ToUpper(p.EnvName)))) + NL
		tgmsg += tg.Code("["+ServerHostname+"]") + NL + NL
		if globalvaluesdiff {
			tgmsg += tg.Code(p.GlobalValuesFilename()) + " changed" + NL + NL
		}
		if valuesdiff {
			tgmsg += tg.Code(p.ValuesFilename()) + " changed" + NL + NL
		}
		if envvaluesdiff {
			tgmsg += tg.Code(p.EnvValuesFilename()) + " changed" + NL + NL
		}
		if imagesvaluesdiff!="" {
			tgmsg += tg.Code(p.ImagesValuesFilename()) + " diff:" + NL + tg.Pre(imagesvaluesdiff) + NL + NL
		}
		if localvaluesdiff {
			tgmsg += tg.Code(p.LocalValuesFilename()) + " changed" + NL + NL
		}

		if ! deploynow {
			
			if p.ValuesHash != ValuesReportedHash {
				p.perr("INFO reporting pending update")
				tgmsg += tg.Bold(tg.Esc("NOT UPDATING NOW")) + tg.Esc("; update will start ") + tg.Bold(tg.Esc("in the next allowed time window")) + NL + NL
				tgmsg += tg.Esc("TO FORCE START THIS UPDATE NOW REPLY TO THIS MESSAGE WITH TEXT \"") + tg.Code("NOW") + tg.Esc("\" (UPPERCASE)") + NL + NL
				if tgmsgid, tgerr = p.tglog(tgmsg, 0, 0); tgerr!=nil {
					p.perr(F("ERROR tglog %v", tgerr))
				}
				
				//
				// WRITE REPORTED HASH
				//
				
				err = PutValuesText(p.ValuesReportedHashFilename(), p.ValuesHash)
				if err!=nil {
					return EF("PutValuesText %w", err)
				}
			}
			
			SleepCheckChanSigTerm(PackagesSleepDuration)
			continue
			
		}
		
		p.perr("INFO INSTALLING/UPGRADING HELM RELEASE")
		
		if p.UpdateDelayDuration > 0 {
			tgmsg += tg.Bold(tg.Esc(tg.F("STARTING IN %v", p.UpdateDelayDuration))) + NL + NL
			if tgmsgid, tgerr = p.tglog(tgmsg, 0, tgmsgid); tgerr!=nil {
				p.perr(F("ERROR tglog %v", tgerr))
			}
			p.perr(F("VERBOSE sleeping <%v>", p.UpdateDelayDuration))
			time.Sleep(p.UpdateDelayDuration)
			
		}
		
		//
		// DEPLOY
		//
		
		p.perr(F("VERBOSE preparing helm release"))
		tgmsg += tg.Bold(tg.Esc("STARTED")) + NL + NL
		if tgmsgid, tgerr = p.tglog(tgmsg, 0, tgmsgid); tgerr!=nil {
			p.perr(F("ERROR tglog %v", tgerr))
		}
		
		// PREPARE VALUES
		
		values := make(map[string]interface{})
		
		// why? cert-manager: values don't meet the specifications of the schema
		delete(p.ImagesValues, p.ChartVersionKey)
		
		helmchartutil.MergeTables(values, p.ImagesValues)
		
		if p.LocalValues==nil {
			helmchartutil.MergeTables(values, p.EnvValues)
			helmchartutil.MergeTables(values, p.Values)
			p.perr(F("DEBUG GlobalValuesEnable <%t>", *p.GlobalValuesEnable))
			if *p.GlobalValuesEnable {
				helmchartutil.MergeTables(values, p.GlobalValues)
			}
		} else {
			helmchartutil.MergeTables(values, p.LocalValues)
			if *p.GlobalValuesEnable {
				helmchartutil.MergeTables(values, p.GlobalValues)
			}
		}

		helmchartutil.MergeTables(values, chartfull.Values)

		// TODO make sure values are correctly merged
		//p.perr(F("DEBUG values %+v", values))

		// TODO objects get created in helmbot namespace if namespace not specified in the yaml manifest

		var dryrunstrategy helmaction.DryRunStrategy
		dryrunstrategy = helmaction.DryRunNone
		if *p.DryRun {
			dryrunstrategy = helmaction.DryRunServer
		}

		err = p.WriteValues(p.ValuesHash)
		if err!=nil {
			p.perr(F("ERROR WriteValues [%s] %v", p.ValuesHash, err))
			tgmsg += tg.Bold(tg.Esc("INTERNAL ERROR")) + NL + NL
			if tgmsgid, tgerr = p.tglog(tgmsg, 0, tgmsgid); tgerr!=nil {
				p.perr(F("ERROR tglog %v", tgerr))
			}
			return err
		}

		HelmUpgrade := func() (helmrelease.Releaser, error) {
			p.perr(F("VERBOSE starting helm release upgrade now"))
			// https://pkg.go.dev/helm.sh/helm/v4/pkg/action#Upgrade
			act := helmaction.NewUpgrade(helmactioncfg)
			act.DryRunStrategy = dryrunstrategy
			act.WaitStrategy = helmkube.StatusWatcherStrategy
			if p.NoWaitResources { act.WaitStrategy = helmkube.HookOnlyStrategy }
			act.Namespace = p.Namespace
			act.ServerSideApply = "true"
			act.ForceConflicts = true
			releaser, err := act.Run(p.Name, chartfull, values)
			return releaser, err
		}

		HelmInstall := func() (helmrelease.Releaser, error) {
			p.perr(F("VERBOSE starting helm release install now"))
			// https://pkg.go.dev/helm.sh/helm/v4/pkg/action#Install
			act := helmaction.NewInstall(helmactioncfg)
			act.DryRunStrategy = dryrunstrategy
			act.WaitStrategy = helmkube.StatusWatcherStrategy
			if p.NoWaitResources { act.WaitStrategy = helmkube.HookOnlyStrategy }
			act.CreateNamespace = true
			act.Namespace = p.Namespace
			act.ReleaseName = p.Name
			act.ServerSideApply = true
			act.ForceConflicts = true
			releaser, err := act.Run(chartfull, values)
			return releaser, err
		}

		if pp := p.UninstallBeforeUpdate; len(pp)>0 {
			for _, pname := range pp {
				p.perr(F("INFO helm uninstall [%s]", pname))
			}
		}

		var releaser helmrelease.Releaser
		var err2 error
		if isinstalled {
			releaser, err = HelmUpgrade()
		} else {
			releaser, err = HelmInstall()
			if err!=nil {
				err2 = err
				p.perr(F("ERROR helm Run %v", err))
				p.perr(F("ERROR helm Run trying upgrade"))
				releaser, err = HelmUpgrade()
			}
		}

		if err!=nil {
			p.perr(F("ERROR helm Run %v", err))
			errtext := F("%v", err)
			if err2!=nil { errtext = F("%v", err2) + NL + errtext }
			if len(errtext) > 2000 {
				errtext = errtext[:1000] + NL + NL + "---cut---" + NL + NL + errtext[len(errtext)-1000:]
			}
			tgmsg += tg.Bold(tg.Esc("ERROR")) + NL + NL + tg.Pre(errtext) + NL + NL
			if _, tgerr = p.tglog(tgmsg, 0, tgmsgid); tgerr!=nil {
				p.perr(F("ERROR tglog %v", tgerr))
			}
			return err
		}

		releaseraccessor, err := helmrelease.NewAccessor(releaser)
		if err!=nil { return err }

		// TODO delay helmbot self-update for saving deployed values and hash

		p.perr(F(
			"INFO installed "+
				"status [%s] "+
				"release [%s] "+
				"namespace [%s] "+
				"name [%s] "+
				"version [%s] "+
				"appversion [%s] "+
				"hashid [%s] ",
			AtonString(releaseraccessor.Status()),
			AtonString(releaseraccessor.Name()),
			AtonString(releaseraccessor.Namespace()),
			AtonString(chartfull.Metadata.Name),
			AtonString(chartfull.Metadata.Version),
			AtonString(chartfull.Metadata.AppVersion),
			AtonString(p.HashId()),
		))
		releasernotes := strings.TrimSpace(releaseraccessor.Notes())
		if releasernotes!="" {
			p.perr(
				"installed "+
				"notes [-"+NL+
				releasernotes+NL+
				"-]",
			)
		}
		
		var updatestatus string
		updatestatus += tg.F("status %s", releaseraccessor.Status()) + NL
		updatestatus += tg.F("release %s", releaseraccessor.Name()) + NL
		updatestatus += tg.F("namespace %s", releaseraccessor.Namespace()) + NL
		updatestatus += tg.F("chart %s", chartfull.Metadata.Name) + NL
		updatestatus += tg.F("version %s", chartfull.Metadata.Version) + NL
		if chartfull.Metadata.AppVersion!="" {
			updatestatus += tg.F("appversion %s", chartfull.Metadata.AppVersion) + NL
		}
		tgmsg += tg.Pre(updatestatus) + NL + NL
		
		if releasernotes!="" {
			notes := releasernotes
			if len(notes) > 2000 {
				notes = notes[:1000] + NL + NL + "---cut---" + NL + NL + notes[len(notes)-1000:]
			}
			tgmsg += tg.Pre(notes) + NL + NL
		}
		
		// TODO TgBossUserIds
		if tgmsgid, tgerr = p.tglog(tgmsg, 0, tgmsgid); tgerr!=nil {
			p.perr(F("ERROR tglog %v", tgerr))
		}
		
		//
		// WRITE DEPLOYED HASH
		//
		
		err = PutValuesText(p.ValuesDeployedHashFilename(), p.ValuesHash)
		if err!=nil {
			tgmsg += tg.Bold(tg.Esc("INTERNAL ERROR")) + NL + NL
			if tgmsgid, tgerr = p.tglog(tgmsg, 0, tgmsgid); tgerr!=nil {
				p.perr(F("ERROR tglog %v", tgerr))
			}
			return EF("PutValuesText %w", err)
		}
		
		//
		// DELETE PERMIT HASH AND REPORTED HASH
		//
		
		err = DeleteValues(p.ValuesPermitHashFilename())
		if err!=nil {
			p.perr(F("VERBOSE WARNING DeleteValues %v", err))
		}
		err = DeleteValues(p.ValuesReportedHashFilename())
		if err!=nil {
			p.perr(F("VERBOSE WARNING DeleteValues %v", err))
		}
		
		//
		// WRITE DEPLOYED VALUES
		//
		
		err = p.WriteValues("")
		if err!=nil {
			p.perr(F("ERROR WriteValues %v", err))
			tgmsg += tg.Bold(tg.Esc("INTERNAL ERROR")) + NL + NL
			if tgmsgid, tgerr = p.tglog(tgmsg, 0, tgmsgid); tgerr!=nil {
				p.perr(F("ERROR tglog %v", tgerr))
			}
			return err
		}
		
		tgmsg += tg.Bold(tg.Esc(tg.F("%s %s UPDATE FINISHED", strings.ToUpper(p.ChartName), strings.ToUpper(p.EnvName)))) + NL + NL
		if tgmsgid, tgerr = p.tglog(tgmsg, 0, tgmsgid); tgerr!=nil {
			p.perr(F("ERROR tglog %v", tgerr))
		}

		//
		// DEPLOY FINISHED
		//
		
		CheckChanSigTerm()
		SleepCheckChanSigTerm(PackagesSleepDuration)
		continue
		
	}
	
	return nil
	
}

func ProcessServersPackages(servers []ServerConfig) (packages []PackageConfig, err error) {
	for _, s := range servers {
		if s.ServerHostname != ServerHostname { continue }
		if s.AllowedHours!=nil {
			s.AllowedHoursList = strings.Fields(*s.AllowedHours)
		}
		if s.Timezone==nil || *s.Timezone=="" {
			tzutc := "UTC"
			s.Timezone = &tzutc
			s.TimezoneLocation = time.UTC
		} else {
			s.TimezoneLocation, err = time.LoadLocation(*s.Timezone)
			if err!=nil { return nil, err }
		}
		if s.UpdateInterval!=nil && *s.UpdateInterval!="" {
			s.UpdateIntervalDuration, err = time.ParseDuration(*s.UpdateInterval)
			if err!=nil { return nil, err }
		}
		if s.UpdateDelay!=nil && *s.UpdateDelay!="" {
			s.UpdateDelayDuration, err = time.ParseDuration(*s.UpdateDelay)
			if err!=nil { return nil, err }
		}
		if s.GlobalValuesEnable==nil { s.GlobalValuesEnable = &FALSE }
		if s.DryRun==nil { s.DryRun = &FALSE }
		for _, p := range s.Packages {
			if p.ChartName=="" { return nil, EF("package ChartName is empty") }
			if p.EnvName=="" { p.EnvName = s.EnvName }
			if p.EnvName=="" { return nil, EF("package EnvName is empty") }
			p.Name = F("%s-%s", p.ChartName, p.EnvName)
			if p.Namespace=="" {
				if s.Namespace!="" {
					p.Namespace = s.Namespace
				} else {
					p.Namespace = F("%s-%s", p.ChartName, p.EnvName)
				}
			}
			p.ServerHostname = &s.ServerHostname
			if p.AllowedHours==nil {
				p.AllowedHours = s.AllowedHours
				p.AllowedHoursList = s.AllowedHoursList
			} else {
				p.AllowedHoursList = strings.Fields(*p.AllowedHours)
			}
			if p.Timezone==nil {
				p.Timezone = s.Timezone
				p.TimezoneLocation = s.TimezoneLocation
			}
			if p.AlwaysForceNow==nil {
				if s.AlwaysForceNow==nil {
					varfalse := false
					p.AlwaysForceNow = &varfalse
				} else {
					p.AlwaysForceNow = s.AlwaysForceNow
				}
			}
			if p.UpdateInterval==nil {
				p.UpdateInterval = s.UpdateInterval
				p.UpdateIntervalDuration = s.UpdateIntervalDuration
			} else {
				p.UpdateIntervalDuration, err = time.ParseDuration(*p.UpdateInterval)
				if err!=nil { return nil, err }
			}
			if p.UpdateDelay==nil {
				p.UpdateDelay = s.UpdateDelay
				p.UpdateDelayDuration = s.UpdateDelayDuration
			} else {
				p.UpdateDelayDuration, err = time.ParseDuration(*p.UpdateDelay)
				if err!=nil { return nil, err }
			}
			if p.ChartVersion!="" && p.ChartVersionPrefix!="" && ! strings.HasPrefix(p.ChartVersion, p.ChartVersionPrefix) {
				return nil, EF("package ChartVersion does not match ChartVersionPrefix")
			}
			if p.ChartVersionKey=="" {
				ww := strings.Split(p.ChartName, "-")
				for i := range ww {
					ww[i] = textcases.Title(textlanguage.English, textcases.NoLower).String(ww[i])
				}
				p.ChartVersionKey = "HelmChartVersion" + strings.Join(ww, "")
			}
			if p.TgChatId==nil { p.TgChatId = s.TgChatId }
			if p.TgMentions==nil { p.TgMentions = s.TgMentions }
			if p.DryRun==nil { p.DryRun = s.DryRun }
			if p.GlobalValuesEnable==nil { p.GlobalValuesEnable = s.GlobalValuesEnable }
			p.GlobalValues = make(map[string]interface{})
			p.Values = make(map[string]interface{})
			p.EnvValues = make(map[string]interface{})
			p.ImagesValues = make(map[string]interface{})
			packages = append(packages, p)
		}
	}
	return packages, nil
}

func GetValuesText(fname string, valuestext *string, notexistok bool) (err error) {
	if YssClient.Url!="" { return GetValuesTextYss(fname, valuestext, notexistok) }
	if ValuesS3UrlHost!="" { return GetValuesTextS3(fname, valuestext, notexistok) }
	return GetValuesTextFile(fname, valuestext, notexistok)
}

func GetValues(fname string, valuestext *string, values interface{}) (err error) {
	if YssClient.Url!="" { return GetValuesYss(fname, valuestext, values) }
	if ValuesS3UrlHost!="" { return GetValuesS3(fname, valuestext, values) }
	return GetValuesFile(fname, valuestext, values)
}

func PutValuesText(fname string, valuestext string) (err error) {
	if YssClient.Url!="" { return PutValuesTextYss(fname, valuestext) }
	if ValuesS3UrlHost!="" { return PutValuesTextS3(fname, valuestext) }
	return PutValuesTextFile(fname, valuestext)
}

func DeleteValues(fname string) (err error) {
	if YssClient.Url!="" { return DeleteValuesYss(fname) }
	if ValuesS3UrlHost!="" { return DeleteValuesS3(fname) }
	return DeleteValuesFile(fname)
}

func GetValuesTextFile(fname string, valuestext *string, notexistok bool) (err error) {
	fpath := filepath.Join(ConfigDir, fname)
	bb, err := os.ReadFile(fpath)
	if os.IsNotExist(err) && ! notexistok {
		return EF("GetValuesTextFile [%s] does not exist", fname)
	} else if os.IsNotExist(err) && notexistok {
	} else if err!=nil {
		return EF("GetValuesTextFile [%s] %w", fname, err)
	}
	if valuestext!=nil {
		*valuestext = string(bb)
	}
	return nil
}

func GetValuesFile(fname string, valuestext *string, values interface{}) (err error) {
	if valuestext==nil {
		var valuestext1 string
		valuestext = &valuestext1
	}
	err = GetValuesTextFile(fname, valuestext, false)
	if err!=nil {
		return EF("GetValuesFile [%s] GetValuesTextFile %w", fname, err)
	}
	d := yaml.NewDecoder(strings.NewReader(*valuestext))
	err = d.Decode(values)
	if err!=nil {
		return EF("GetValuesFile [%s] Decode %w", fname, err)
	}
	return nil
}

func PutValuesTextFile(fname string, valuestext string) (err error) {
	fpath := filepath.Join(ConfigDir, fname)
	err = os.WriteFile(fpath, []byte(valuestext), 0644)
	if err!=nil {
		return EF("PutValuesTextFile [%s] %w", fname, err)
	}
	return nil
}

func DeleteValuesFile(fname string) (err error) {
	perr(F("DEBUG DeleteValuesFile [%s]", fname))
	//fpath := filepath.Join(ConfigDir, fname)
	// TODO delete filepath
	return nil
}

// aws4 signature
func S3NewRequest(method, name string, payload []byte) (req *http.Request, err error) {
	req, err = http.NewRequest(method, ValuesS3Url+name, bytes.NewBuffer(payload))
	if err!=nil { return nil, err }
	req.Header.Set("User-Agent", "helmbot")
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Host = ValuesS3UrlHost
	tnow := time.Now().UTC()
	tnowheader := tnow.Format("20060102T150405Z")
	tnowdate := tnow.Format("20060102")
	region := strings.Split(ValuesS3UrlHost, ".")[0]
	service := "s3"
	payloadhash := sha256.Sum256(payload)
	payloadhashhex := hex.EncodeToString(payloadhash[:])
	req.Header.Set("X-Amz-Date", tnowheader)
	req.Header.Set("X-Amz-Content-Sha256", payloadhashhex)
	canonicaluri := req.URL.EscapedPath()
	if canonicaluri=="" { canonicaluri = "/" }
	canonicalquerystring := req.URL.Query().Encode()
	canonicalheaders := ""+
		"content-type:"+req.Header.Get("Content-Type")+NL+
		"host:"+ValuesS3UrlHost+NL+
		"x-amz-content-sha256:"+payloadhashhex+NL+
		"x-amz-date:"+tnowheader+NL
	signedheaders := "content-type;host;x-amz-content-sha256;x-amz-date"
	canonicalrequest := method+NL+canonicaluri+NL+canonicalquerystring+NL+canonicalheaders+NL+signedheaders+NL+payloadhashhex
	canonicalrequesthash := sha256.Sum256([]byte(canonicalrequest))
	canonicalrequesthashhex := hex.EncodeToString(canonicalrequesthash[:])
	credentialscope := tnowdate+"/"+region+"/"+service+"/aws4_request"
	stringtosign := "AWS4-HMAC-SHA256"+NL+tnowheader+NL+credentialscope+NL+canonicalrequesthashhex
	aws4sign := func(key []byte, value string) []byte {
		aws4hmac := hmac.New(sha256.New, key)
		aws4hmac.Write([]byte(value))
		return aws4hmac.Sum(nil)
	}
	datekey := aws4sign([]byte("AWS4"+ValuesS3Pass), tnowdate)
	regionkey := aws4sign(datekey, region)
	servicekey := aws4sign(regionkey, service)
	signingkey := aws4sign(servicekey, "aws4_request")
	signaturehmac := hmac.New(sha256.New, signingkey)
	signaturehmac.Write([]byte(stringtosign))
	signature := hex.EncodeToString(signaturehmac.Sum(nil))
	authorization := "AWS4-HMAC-SHA256 Credential="+ValuesS3User+"/"+credentialscope+", SignedHeaders="+signedheaders+", Signature="+signature
	req.Header.Set("Authorization", authorization)
	return req, nil
}
func DeleteValuesS3(name string) (err error) {
	perr(F("DEBUG DeleteValuesS3 [%s]", AtonString(name)))
	if req, err := S3NewRequest(http.MethodDelete, name, nil); err!=nil {
		return EF("DeleteValuesS3 [%s] %w", AtonString(name), err)
	} else if resp, err := http.DefaultClient.Do(req); err!=nil {
		return EF("DeleteValuesS3 [%s] %w", AtonString(name), err)
	} else if resp.StatusCode != 200 {
		return EF("DeleteValuesS3 [%s] s3 server response status %s", AtonString(name), resp.Status)
	}
	return nil
}
func GetValuesTextS3(name string, valuestext *string, notexistok bool) (err error) {
	var respbody string
	if req, err := S3NewRequest(http.MethodGet, name, nil); err!=nil {
		return EF("%s: %w", name, err)
	} else if resp, err := http.DefaultClient.Do(req); err!=nil {
		return EF("%s: %w", name, err)
	} else if resp.StatusCode == 404 && ! notexistok {
		return EF("%s: s3 server response status %s", name, resp.Status)
	} else if resp.StatusCode == 404 && notexistok {
		respbody = ""
	} else if resp.StatusCode != 200 {
		bb, err := ioutil.ReadAll(resp.Body)
		if err!=nil { perr(F("ERROR GetValuesTextS3 resp.Body ReadAll %v", err)) }
		return EF("%s: s3 server response status <%d> body [%s]", name, resp.StatusCode, string(bb))
	} else if bb, err := ioutil.ReadAll(resp.Body); err!=nil {
		return EF("%s: %w", name, err)
	} else {
		respbody = string(bb)
	}
	*valuestext = respbody
	return nil
}
func GetValuesS3(name string, valuestext *string, values interface{}) (err error) {
	if valuestext==nil {
		var valuestext1 string
		valuestext = &valuestext1
	}
	err = GetValuesTextS3(name, valuestext, false)
	if err!=nil { return EF("GetValuesS3 [%s] GetValuesTextS3 %w", name, err) }
	d := yaml.NewDecoder(strings.NewReader(*valuestext))
	err = d.Decode(values)
	if err!=nil { return EF("GetValuesS3 [%s] Decode %w", name, err) }
	return nil
}
func PutValuesTextS3(name string, valuestext string) (err error) {
	perr(F(
		"DEBUG PutValuesTextS3 len %d %s [%s]", 
		len(valuestext), name, strings.ReplaceAll(valuestext, NL, " <nl> "),
	))
	if req, err := S3NewRequest(http.MethodPut, name, []byte(valuestext)); err!=nil {
		return EF("PutValuesTextS3 [%s] %w", name, err)
	} else if resp, err := http.DefaultClient.Do(req); err!=nil {
		return EF("PutValuesTextS3 [%s] %w", name, err)
	} else if resp.StatusCode != 200 {
		return EF("PutValuesTextS3 [%s] s3 server response status %s", name, resp.Status)
	}
	return nil
}

func DeleteValuesYss(name string) (err error) {
	err = YssClient.Delete(name)
	return err
}
func GetValuesTextYss(name string, valuestext *string, notexistok bool) (err error) {
	bb, err := YssClient.Get(name)
	if err!=nil {
		// TODO check err is not exist
		if notexistok { return nil }
		return err
	}
	respbody := string(bb)
	*valuestext = respbody
	return nil
}
func GetValuesYss(name string, valuestext *string, values interface{}) (err error) {
	if valuestext==nil {
		var valuestext1 string
		valuestext = &valuestext1
	}
	err = GetValuesTextYss(name, valuestext, false)
	if err!=nil { return EF("GetValuesYss [%s] GetValuesTextYss %w", name, err) }
	de := yaml.NewDecoder(strings.NewReader(*valuestext))
	err = de.Decode(values)
	if err!=nil { return EF("GetValuesYss [%s] Decode %w", name, err) }
	return nil
}
func PutValuesTextYss(name string, valuestext string) (err error) {
	err = YssClient.Put(name, []byte(valuestext))
	return err
}

type VersionSlice []string
func (vv VersionSlice) Len() int { return len(vv) }
func (vv VersionSlice) Swap(i, j int) { vv[i], vv[j] = vv[j], vv[i] }
func (vv VersionSlice) Less(a, b int) bool {
	va, err := semver.NewVersion(vv[a])
	if err!=nil { return true }
	vb, err := semver.NewVersion(vv[b])
	if err!=nil { return false }
	return va.LessThan(vb)
}

type DrVersions []string
func (vv DrVersions) Len() int { return len(vv) }
func (vv DrVersions) Swap(i, j int) { vv[i], vv[j] = vv[j], vv[i] }
func (vv DrVersions) Less(i, j int) bool {
	v1, v2 := vv[i], vv[j]
	v1s := strings.Split(v1, ".")
	v2s := strings.Split(v2, ".")
	if len(v1s) < len(v2s) {
		return true
	} else if len(v1s) > len(v2s) {
		return false
	}
	for e := range v1s {
		d1, _ := strconv.Atoi(v1s[e])
		d2, _ := strconv.Atoi(v2s[e])
		if d1 < d2 {
			return true
		} else if d1 > d2 {
			return false
		}
	}
	return false
}

func drlatestyaml(helmvalues map[string]interface{}, drlatestyamlitems []DrLatestYamlItem, imagesvalues *map[string]interface{}) (err error) {
	if len(drlatestyamlitems)==0 {
		perr(F("DEBUG drlatestyaml drlatestyamlitems empty"))
		return nil
	}
	perr(F("DEBUG drlatestyaml helmvalues{%s} drlatestyamlitems(%+v)", AtonMap(helmvalues), drlatestyamlitems))
	for hvkey, hvvalue := range helmvalues {
		var drerr error = nil
		for _, e := range drlatestyamlitems {
			if ! strings.HasPrefix(hvkey, e.KeyPrefix) { continue }
			imagename := hvkey
			imagenamereplace := e.KeyPrefixReplace + strings.TrimPrefix(imagename, e.KeyPrefix)
			perr(F("DEBUG drlatestyaml [%s]", AtonString(imagename)))
			if v, ok := helmvalues[imagenamereplace]; ok {
				if s, ok := v.(string); ok && s!="" {
					perr(F("DEBUG drlatestyaml [%s] found [%s][%s]", AtonString(imagename), AtonString(imagenamereplace), s))
					(*imagesvalues)[imagenamereplace] = s
					break
				} else if ok && s=="" {
					perr(F("DEBUG drlatestyaml [%s] found [%s][]", AtonString(imagename), AtonString(imagenamereplace)))
				} else {
					perr(F("DEBUG drlatestyaml [%s] found [%s]{ %#v }", AtonString(imagename), AtonString(imagenamereplace), v))
				}
			}
			perr(F("DEBUG drlatestyaml [%s] empty, fetching versions list", AtonString(imagenamereplace)))
			imageurl := hvvalue.(string)
			if ! strings.HasPrefix(imageurl, "https://") && ! strings.HasPrefix(imageurl, "http://") {
				imageurl = "https://" + imageurl
			}
			var u *url.URL
			u, err = url.Parse(imageurl)
			if err!=nil {
				return EF("url.Parse [%s] [%s] %w", imagename, imageurl, err)
			}
			RegistryUrl := u.Scheme + "://" + u.Host
			RegistryRepository := u.Path
			//perr(F("DEBUG drlatestyaml registry [%s] [%s]", RegistryUrl, RegistryRepository))
			dr := dregistry.NewInsecure(RegistryUrl, e.RegistryUsername, e.RegistryPassword)
			dr.Logf = dregistry.Quiet
			// TODO hangs here ?
			imagetags, err := dr.Tags(RegistryRepository)
			if err!=nil {
				drerr = EF("registry.Tags [%s] [%s] %w", imagename, imageurl, err)
				continue
			}
			sort.Sort(sort.Reverse(DrVersions(imagetags)))
			perr(F("DEBUG drlatestyaml [%s] tags (%s)", AtonString(imagename), AtonListStrings(imagetags)))
			if len(imagetags)>0 {
				drerr = nil
				imagetag := imagetags[0]
				perr(F("DEBUG drlatestyaml [%s] setting to [%s]", AtonString(imagenamereplace), AtonString(imagetag)))
				(*imagesvalues)[imagenamereplace] = imagetag
				break
			}
		}
		if drerr!=nil { return drerr }
	}
	return nil
}

func ImagesValuesToList(imagesvaluesmap map[string]interface{}) (imagesvalueslist []map[string]interface{}, imagesvaluestext string, err error) {
	imagesvalueslist = make([]map[string]interface{}, 0)
	for k, v := range imagesvaluesmap {
		imagesvalueslist = append(imagesvalueslist, map[string]interface{}{k: v})
	}
	sort.Slice(
		imagesvalueslist,
		func(i, j int) bool {
			for ik := range imagesvalueslist[i] {
				for jk := range imagesvalueslist[j] {
					return ik < jk
				}
			}
			return false
		},
	)
	for _, iv := range imagesvalueslist {
		if bb, err := yaml.MarshalWithOptions(iv, yaml.JSON(), yaml.Flow(false)); err!=nil {
			return nil, "", EF("yaml.Marshal %w", err)
		} else {
			imagesvaluestext += string(bb)
		}
	}
	return imagesvalueslist, imagesvaluestext, nil
}

func TgSetWebhook(url string, allowedupdates []string, secrettoken string) error {
	perr(F("DEBUG TgSetWebhook url [%s] allowedupdates (%s)) secrettoken [%s]", url, allowedupdates, secrettoken))
	swreq := TgSetWebhookRequest{
		Url: url,
		MaxConnections: TgWebhookMaxConnections,
		AllowedUpdates: allowedupdates,
		SecretToken: secrettoken,
	}
	swreqjs, err := json.Marshal(swreq)
	if err!=nil { return err }
	swreqjsBuffer := bytes.NewBuffer(swreqjs)
	var resp *http.Response
	// TODO TgApiUrl
	tgapiurl := F("%s/bot%s/setWebhook", TgApiUrl, TgToken)
	resp, err = http.Post(
		tgapiurl,
		"application/json",
		swreqjsBuffer,
	)
	if err!=nil {
		return EF("url [%s] data [%s] error %v", AtonString(tgapiurl), AtonString(string(swreqjs)), err)
	}
	var swresp TgSetWebhookResponse
	var swrespbody []byte
	swrespbody, err = io.ReadAll(resp.Body)
	if err!=nil { return EF("io.ReadAll: %w", err) }
	err = json.NewDecoder(bytes.NewBuffer(swrespbody)).Decode(&swresp)
	if err!=nil { return EF("json.Decoder.Decode: %w", err) }
	if ! swresp.OK || ! swresp.Result {
		return EF("url [%s] data [%s] api response not ok %+v", AtonString(tgapiurl), AtonString(string(swreqjs)), swresp)
	}
	return nil
}

type TgSetWebhookRequest struct {
	Url string `json:"url"`
	MaxConnections int64 `json:"max_connections"`
	AllowedUpdates []string `json:"allowed_updates"`
	SecretToken string `json:"secret_token,omitempty"`
}

type TgSetWebhookResponse struct {
	OK bool   `json:"ok"`
	Description string `json:"description"`
	Result bool   `json:"result"`
}

func AtonString(tt string) (aton string) {
	aton = tt
	aton = strings.ReplaceAll(aton, "[", "[[")
	aton = strings.ReplaceAll(aton, CR, "[\\r")
	aton = strings.ReplaceAll(aton, NL, "[\\n")
	aton = strings.ReplaceAll(aton, "]", "[]")
	return aton
}
func AtonMap(mm map[string]any) (aton string) {
	var kk []string
	for k := range mm { kk = append(kk, k) }
	slices.Sort(kk)
	var ssb strings.Builder
	for _, k := range kk {
		if s, ok := mm[k].(string); ok {
			ssb.WriteString(F("[%s][%s] ", AtonString(k), AtonString(s)))
		} else if j, ok := mm[k].(int); ok {
			ssb.WriteString(F("[%s]<%d> ", AtonString(k), j))
		} else if j, ok := mm[k].(int32); ok {
			ssb.WriteString(F("[%s]<%d> ", AtonString(k), j))
		} else if j, ok := mm[k].(int64); ok {
			ssb.WriteString(F("[%s]<%d> ", AtonString(k), j))
		} else if j, ok := mm[k].(uint); ok {
			ssb.WriteString(F("[%s]<%d> ", AtonString(k), j))
		} else if j, ok := mm[k].(uint32); ok {
			ssb.WriteString(F("[%s]<%d> ", AtonString(k), j))
		} else if j, ok := mm[k].(uint64); ok {
			ssb.WriteString(F("[%s]<%d> ", AtonString(k), j))
		} else if j, ok := mm[k].(float32); ok {
			ssb.WriteString(F("[%s]<%f> ", AtonString(k), j))
		} else if j, ok := mm[k].(float64); ok {
			ssb.WriteString(F("[%s]<%f> ", AtonString(k), j))
		} else if j, ok := mm[k].(bool); ok {
			ssb.WriteString(F("[%s]<%t> ", AtonString(k), j))
		} else if t, ok := mm[k].(time.Time); ok {
			ssb.WriteString(F("[%s]<%s> ", AtonString(k), t))
		} else if t, ok := mm[k].(time.Duration); ok {
			ssb.WriteString(F("[%s]<%s> ", AtonString(k), t))
		} else if aa, ok := mm[k].([]any); ok {
			ssb.WriteString(F("[%s]( %s ) ", AtonString(k), AtonList(aa)))			
		} else if aa, ok := mm[k].(map[string]any); ok {
			ssb.WriteString(F("[%s]{%s} ", AtonString(k), AtonMap(aa)))			
		} else {
			ssb.WriteString(F("[%s]{%s} ", AtonString(k), AtonString(F("%#v", mm[k]))))
		}
	}
	aton = ssb.String()
	return aton
}
func AtonList(aa []any) (aton string) {
	var ssb strings.Builder
	for _, v := range aa {
		if s, ok := v.(string); ok {
			ssb.WriteString(F("[%s] ", AtonString(s)))
		} else if j, ok := v.(int); ok {
			ssb.WriteString(F("<%d> ", j))
		} else if j, ok := v.(int32); ok {
			ssb.WriteString(F("<%d> ", j))
		} else if j, ok := v.(int64); ok {
			ssb.WriteString(F("<%d> ", j))
		} else if j, ok := v.(uint); ok {
			ssb.WriteString(F("<%x> ", j))
		} else if j, ok := v.(uint32); ok {
			ssb.WriteString(F("<%x> ", j))
		} else if j, ok := v.(uint64); ok {
			ssb.WriteString(F("<%x> ", j))
		} else if j, ok := v.(float32); ok {
			ssb.WriteString(F("<%f> ", j))
		} else if j, ok := v.(float64); ok {
			ssb.WriteString(F("<%f> ", j))
		} else if j, ok := v.(bool); ok {
			ssb.WriteString(F("[%s]<%t> ", j))
		} else if t, ok := v.(time.Time); ok {
			ssb.WriteString(F("<%s> ", t))
		} else if t, ok := v.(time.Duration); ok {
			ssb.WriteString(F("<%s> ", t))
		} else if aa, ok := v.([]any); ok {
			ssb.WriteString(F("(%s) ", AtonList(aa)))			
		} else if aa, ok := v.(map[string]any); ok {
			ssb.WriteString(F("{%s} ", AtonMap(aa)))			
		} else {
			ssb.WriteString(F("{%s} ", AtonString(F("%+v", v))))
		}
	}
	aton = ssb.String()
	return aton
}
func AtonListStrings(ss []string) (aton string) {
	var ssb strings.Builder
	for _, s := range ss { ssb.WriteString("["+AtonString(s)+"] ") }
	aton = ssb.String()
	return aton
}

func fmttime(t time.Time) (ts string) {
	ts = F(
		"%d:%02d%02d::%02d%02d",
		t.Year()%1000, t.Month(), t.Day(), t.Hour(), t.Minute(),
	)
	// https://pkg.go.dev/time#Time.Zone
	if _, tzoffset := t.Zone(); tzoffset==0 { ts += "+" } else { ts += "-" }
	return ts
}

func dirExists(path string) bool {
	s, err := os.Stat(path)
	if os.IsNotExist(err) { return false }
	return err==nil && s.IsDir()
}

func fileExists(path string) bool {
	s, err := os.Stat(path)
	if os.IsNotExist(err) { return false }
	return err==nil && s.Mode().IsRegular()
}

func perr(msg string) {
	if strings.HasPrefix(msg, "DEBUG") && ! DEBUG { return }
	if strings.HasPrefix(msg, "VERBOSE") && ! VERBOSE { return }
	tnow := time.Now()
	if TgToken!="" { msg = strings.ReplaceAll(msg, TgToken, "[TgToken]") }
	if TgWebhookToken!="" { msg = strings.ReplaceAll(msg, TgWebhookToken, "[TgWebhookToken]") }
	fmt.Fprint(os.Stderr, "<"+fmttime(tnow)+">"+SP+msg+NL)
}

func (p *PackageConfig) perr(msg string) {
	if strings.HasPrefix(msg, "DEBUG") && ! DEBUG { return }
	if strings.HasPrefix(msg, "VERBOSE") && ! VERBOSE { return }
	perr(SPAC+p.Name+SP+msg)
}

func (p *PackageConfig) tglog(tgmsg string, tgreplyid, tgeditid int64) (msgid int64, err error) {
	tgchatid := TgBossUserIds[0]
	if p.TgChatId!=nil { tgchatid = *p.TgChatId }
	tgmsg += tg.Code(p.HashId())
	return tglog(tgmsg, tgchatid, tgreplyid, tgeditid)
}

func tglog(msg string, chatid, replyid, editid int64) (msgid int64, err error) {
	perr("INFO tglog chatid<%d> replyid<%d> editid<%d> msg[-" + NL + msg + NL + "-]")
	req := tg.SendMessageRequest{
		ChatId: FI(chatid, 10),
		MessageId: editid,
		ReplyToMessageId: replyid,
		Text: msg,
		ParseMode: TgParseMode,
		DisableNotification: TgDisableNotification,
	}
	var reqjs []byte
	reqjs, err = json.Marshal(req)
	if err!=nil { return 0, err }
	reqjsBuffer := bytes.NewBuffer(reqjs)
	// TODO TgApiUrl
	tgurl := F("%s/bot%s/sendMessage", TgApiUrl, TgToken)
	if req.MessageId!=0 {
		tgurl = F("%s/bot%s/editMessageText", TgApiUrl, TgToken)
	}
	var resp *http.Response
	// https://pkg.go.dev/http#Post
	hclient := &http.Client{Timeout: HttpTimeoutDef}
	resp, err = hclient.Post( tgurl, "application/json", reqjsBuffer, )
	if err!=nil { return 0, err }
	var tgresp tg.MessageResponse
	err = json.NewDecoder(resp.Body).Decode(&tgresp)
	if err!=nil { return 0, err }
	if ! tgresp.Ok {
		return 0, EF("url [%s] data [%s] api response not ok %+v", AtonString(tgurl), AtonString(string(reqjs)), tgresp)
	}
	return tgresp.Result.MessageId, nil
}


func init() {
	var err error
	perr(F("INFO helmbot version [%s]", VERSION))
	HOSTNAME, err = os.Hostname()
	if err!=nil {
		perr(F("ERROR get hostname %v", err))
		exit(1)
	}
	perr(F("INFO HOSTNAME [%s]", HOSTNAME))
	UpdateHashIdRe, err = regexp.Compile(UpdateHashIdReString)
	if err!=nil {
		perr(F("ERROR regexp [%s] compile %v", UpdateHashIdReString, err))
		exit(1)
	}
	if os.Getenv("VERBOSE")!="" { VERBOSE = true }
	if os.Getenv("DEBUG")!="" {
		DEBUG = true
		tg.DEBUG = DEBUG
		//YssClient.DEBUG = DEBUG
		VERBOSE = true
	}
	perr(F("INFO VERBOSE <%t>", VERBOSE))
	perr(F("INFO DEBUG <%t>", DEBUG))
	ServerHostname = os.Getenv("ServerHostname")
	if ServerHostname=="" {
		perr(F("ERROR empty ServerHostname env var"))
		exit(1)
	}
	ConfigDir = os.Getenv("ConfigDir")
	perr(F("INFO ConfigDir [%s]", ConfigDir))
	if ConfigDir=="" {
		perr(F("ERROR empty ConfigDir env var"))
		exit(1)
	}
	if ! filepath.IsAbs(ConfigDir) {
		perr(F("ERROR ConfigDir [%s] must be an absolute path", ConfigDir))
		exit(1)
	}
	if ! dirExists(ConfigDir) {
		perr(F("ERROR ConfigDir [%s] does not exist", ConfigDir))
		exit(1)
	}
	ConfigFilename = os.Getenv("ConfigFilename")
	perr(F("INFO ConfigFilename [%s]", ConfigFilename))
	HostConfigFilename = os.Getenv("HostConfigFilename")
	perr(F("INFO HostConfigFilename [%s]", HostConfigFilename))
	if v := os.Getenv("PackagesUpgradeInterval"); v!="" {
		if d, err := time.ParseDuration(v); err!=nil {
			perr(F("ERROR parse duration PackagesUpgradeInterval [%s] %v", v, err))
			exit(1)
		} else {
			PackagesUpgradeInterval = d
		}
	} else {
		perr(F("ERROR empty PackagesUpgradeInterval env var"))
		exit(1)
	}
	perr(F("INFO PackagesUpgradeInterval <%s>", PackagesUpgradeInterval))
	if v := os.Getenv("ValuesYssUrl"); v=="" {
		perr(F("WARNING empty ValuesYssUrl env var"))
	} else if _, err := url.Parse(v); err!=nil {
		perr(F("ERROR ValuesYssUrl [%s] parse %v", v, err))
		exit(1)
	} else {
		YssClient.Url = v
	}
	perr(F("INFO YssClient.Url [%s]", YssClient.Url))
	if v := os.Getenv("ValuesYssPass"); v!="" {
		YssClient.Pass = v
	}
	perr(F("INFO YssClient.Pass [%s]", YssClient.Pass))
	if YssClient.Pass=="" && YssClient.Url!="" {
		perr(F("WARNING empty ValuesYssPass env var"))
	}
	ValuesS3Url = os.Getenv("ValuesS3Url")
	if ValuesS3Url=="" {
		perr(F("WARNING empty ValuesS3Url env var"))
	} else if u, err := url.Parse(ValuesS3Url); err!=nil {
		perr(F("ERROR ValuesS3Url [%s] parse %v", ValuesS3Url, err))
		exit(1)
	} else {
		ValuesS3UrlHost = u.Host
		ValuesS3UrlPath = u.Path
	}
	perr(F("INFO ValuesS3Url [%s]", ValuesS3Url))
	ValuesS3User = os.Getenv("ValuesS3User")
	if ValuesS3User=="" && ValuesS3UrlHost!="" {
		perr(F("WARNING empty ValuesS3User env var"))
	}
	ValuesS3Pass = os.Getenv("ValuesS3Pass")
	if ValuesS3Pass=="" && ValuesS3UrlHost!="" {
		perr(F("WARNING empty ValuesS3Pass env var"))
	}
	ListenAddr = os.Getenv("ListenAddr")
	if ListenAddr=="" {
		ListenAddr = ListenAddrDefault
	}
	if v := os.Getenv("TgApiUrl"); v!="" {
		TgApiUrl = v
		tg.ApiUrl = TgApiUrl
	}
	perr(F("INFO TgApiUrl [%s]", TgApiUrl))
	perr(F("INFO tg.ApiUrl [%s]", tg.ApiUrl))
	TgToken = os.Getenv("TgToken")
	if TgToken=="" {
		perr(F("ERROR empty TgToken env var"))
		exit(1)
	}
	if TgToken!="" {
		botuserid := strings.Split(TgToken, ":")[0]
		userid, err := strconv.Atoi(botuserid)
		if err!=nil {
			perr(F("ERROR invalid bot user id [%s]", botuserid))
			exit(1)
		}
		TgBotUserId = int64(userid)
	}
	if TgBotUserId==0 {
		perr(F("ERROR empty or invalid bot user id"))
		exit(1)
	}
	TgAdminMention = os.Getenv("TgAdminMention")
	if TgAdminMention=="" {
		perr(F("WARNING empty TgAdminMention env var"))
	}
	TgWebhookHost = os.Getenv("TgWebhookHost")
	if TgWebhookHost=="" {
		perr(F("WARNING empty TgWebhookHost env var"))
	}
	TgWebhookUrl = os.Getenv("TgWebhookUrl")
	perr(F("INFO TgWebhookUrl [%s]", TgWebhookUrl))
	TgWebhookToken = os.Getenv("TgWebhookToken")
	if TgWebhookToken=="" {
		perr(F("WARNING empty TgWebhookToken env var"))
	}
	for _, i := range strings.Fields(os.Getenv("TgChatIds")) {
		if i=="" { continue }
		chatid, err := strconv.Atoi(i)
		if err!=nil || chatid==0 {
			perr(F("WARNING invalid chat id [%s]", i))
		}
		TgChatIds = append(TgChatIds, int64(chatid))
	}
	if len(TgChatIds)==0 && TgWebhookUrl!="" {
		perr(F("ERROR empty or invalid TgChatIds env var"))
		exit(1)
	}
	for _, i := range strings.Fields(os.Getenv("TgBossUserIds")) {
		if i=="" { continue }
		userid, err := strconv.Atoi(i)
		if err!=nil || userid==0 {
			perr(F("WARNING invalid user id [%s]", i))
		}
		TgBossUserIds = append(TgBossUserIds, int64(userid))
	}
	if len(TgBossUserIds)==0 {
		perr(F("ERROR empty or invalid TgBossUserIds env var"))
		exit(1)
	}
}

// TODO tglog replacement for logging to a web page

func main() {
	
	ChanSigTerm = make(chan os.Signal, 1)
	signal.Notify(ChanSigTerm, syscall.SIGTERM, os.Interrupt)
	defer signal.Stop(ChanSigTerm)
	
	go func() {
		healthmux := http.NewServeMux()
		healthmux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
			health := map[string]interface{}{
				"ok": true,
				"PackagesUpgradeInterval": PackagesUpgradeInterval.String(),
				"ServerPackagesUpdateAgo": time.Since(ServerPackagesUpdateLastRun).Truncate(time.Second).String(),
			}
			w.Header().Set("Content-Type", "application/json")
			err := json.NewEncoder(w).Encode(health); 
			if err!=nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
			}
		})
		for {
			err := http.ListenAndServe(HealthListenAddrDefault, healthmux)
			if err!=nil {
				perr(F("ERROR healthmux %+v", err))
				const retryinterval = 11 * time.Second
				time.Sleep(retryinterval)
			}
		}
	}()
	
	if TgWebhookUrl=="" {
		perr(F("INFO TgWebhookUrl is empty so this instance will not register telegram webhook"))
	}
	if TgWebhookUrl!="" {
		perr(F("DEBUG TgWebhookUrl [%s] is not empty so setting webhook with telegram to receive updates", TgWebhookUrl))
		err := TgSetWebhook(TgWebhookUrl, []string{"message", "channel_post"}, TgWebhookToken)
		if err!=nil {
			perr(F("ERROR TgSetWebhook %+v", err))
			exit(1)
		}
		http.HandleFunc("/", Webhook)
		go func() {
			for {
				perr(F("INFO webhook serving requests on [%s]", ListenAddr))
				err := http.ListenAndServe(ListenAddr, nil)
				if err!=nil {
					perr(F("ERROR webhook ListenAndServe %+v", err))
				}
				const retryinterval = 11 * time.Second
				perr(F("INFO webhook retrying ListenAndServe in <%s>", retryinterval))
				SleepCheckChanSigTerm(retryinterval)
			}
		}()
	}
	
	go func() {
		ticker := time.NewTicker(PackagesUpgradeInterval)
		for {
			CheckChanSigTerm()
			ServerPackagesUpdateLastRun = time.Now()
			err := ServerPackagesUpdate()
			if err!=nil {
				perr(F("ERROR packages update %+v", err))
			}
			perr(F("DEBUG packages sleeping"))
			CheckChanSigTerm()
			<-ticker.C
			perr(F("DEBUG ---"))
		}
	}()
	
	perr(F("INFO start done"))
	
	select {}
	
}

