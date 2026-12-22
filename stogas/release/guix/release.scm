(use-modules (gnu packages)
             (guix build-system trivial)
             (guix channels)
             (guix describe)
             (guix download)
             (guix gexp)
             ((guix licenses) #:prefix license:)
             (guix packages)
             (ice-9 match)
             (stogas release packages))

(define %release-root (dirname (dirname (current-filename))))
(define %gateway-root (dirname (dirname %release-root)))

(define (release-file path)
  (local-file (string-append %release-root "/" path)))

(define (gateway-file path)
  (local-file (string-append %gateway-root "/" path) #:recursive? #t))

(define (environment name)
  (or (getenv name) (error "missing release environment variable" name)))

(define %tag (environment "STOGAS_RELEASE_TAG"))

;; The build must run the Guix that channels.scm pins and no other channel.
(define %guix-commit
  (match (current-channels)
    ((channel) (channel-commit channel))))

(define %gcc (specification->package "gcc-toolchain"))

;; The C library that %gcc links the gateway with, which the Rust programs
;; link too.
(define %gcc-libc
  (match (assoc-ref (package-inputs %gcc) "libc")
    ((libc . _) libc)))

;; The Rust builds whose programs the image holds, by the names that bom.json
;; gives them, each with its source and its locked crates.
(define %rust-builds
  (map (match-lambda
         ((name package)
          (list name package (package-source package)
                (map (match-lambda ((crate origin _) (list crate origin)))
                     (assq-ref (package-properties package) 'cargo-crates)))))
       `(("ntpd-rs" ,stogas-ntpd-rs)
         ("pdftext" ,stogas-pdftext)
         ("stogas-verifier" ,stogas-verifier))))

;; The license file that the package of each crate here leaves out, from the
;; crate's repository at the commit that the package names.
(define %crate-license-files
  `(("alloc-stdlib@0.3.0" "LICENSE"
     ,(origin
        (method url-fetch)
        (uri "https://raw.githubusercontent.com/dropbox/rust-alloc-no-stdlib/0a81fd6928ea3b33c8cd484aa4575d50ffb98012/LICENSE")
        (file-name "alloc-stdlib-0.3.0-LICENSE")
        (sha256 (base32 "1bhqwlqrkc08vyhq5a817s2sm6mfwy24rhq0sb2cllf0v4k6zif0"))))
    ("taffy@0.14.0" "LICENSE"
     ,(origin
        (method url-fetch)
        (uri "https://raw.githubusercontent.com/DioxusLabs/taffy/77f385683c1d698c91a23a259f87fdddf26925fb/LICENSE")
        (file-name "taffy-0.14.0-LICENSE")
        (sha256 (base32 "0ympa1b250mccinhpy42ab8aqx2bddifd94ryg63sh9404dayzgr"))))))

;; Where Guix installs the license files of the package NAME that PACKAGE
;; holds.
(define (documentation package name)
  (file-append package "/share/doc/" name "-" (package-version package)))

(package
  (name "stogas-gateway-igvm-release")
  (version (substring %tag 1))
  (source #f)
  (build-system trivial-build-system)
  (arguments
   (list
    #:builder
    (with-extensions (list (specification->package "guile-json@4"))
      (with-imported-modules '((guix build utils))
        #~(begin
            (use-modules (guix build utils)
                         (ice-9 ftw)
                         (ice-9 match)
                         (ice-9 popen)
                         (ice-9 regex)
                         (ice-9 textual-ports)
                         (json)
                         (srfi srfi-1)
                         (srfi srfi-26))

            (define (output-of . command)
              (let* ((port (apply open-pipe* OPEN_READ command))
                     (text (get-string-all port)))
                (unless (zero? (close-pipe port))
                  (error "command failed" command))
                (string-trim-right text)))

            (define (digest program file)
              (car (string-split (output-of program file) #\space)))
            (define (sha512 file)
              (digest "sha512sum" file))

            ;; Canonical JSON sorts object keys.
            (define (canonical value)
              (cond
               ((vector? value)
                (list->vector (map canonical (vector->list value))))
               ((pair? value)
                (sort (map (match-lambda
                             ((key . item) (cons key (canonical item))))
                           value)
                      (lambda (a b) (string<? (car a) (car b)))))
               (else value)))

            (define work (string-append (getcwd) "/work"))
            (define source (string-append work "/source"))
            (define rootfs (string-append work "/rootfs"))
            (define initramfs (string-append work "/initramfs.cpio.zst"))
            (define dsdt (string-append work "/dsdt.aml"))
            (define igvm (string-append #$output "/gateway.igvm"))
            (define kernel #$(file-append stogas-linux "/bzImage"))
            (define kernel-config #$(file-append stogas-linux "/.config"))
            (define igvmmeasure
              #$(file-append stogas-igvmmeasure "/bin/igvmmeasure"))
            (define cmdline #$(release-file "guix/cmdline.txt"))
            (define dsdt-source #$(release-file "guix/dsdt.asl"))
            (define ntp-config #$(release-file "guix/ntp.toml"))
            (define launch-policies #$(release-file "snp-launch-policies.json"))
            ;; Verifiers bind the embedded launch policies to the hash of
            ;; this file, so the file must be canonical JSON.
            (define launch-policies-value
              (canonical (call-with-input-file launch-policies json->scm)))
            (unless (string=? (call-with-input-file launch-policies get-string-all)
                              (string-append
                               (scm->json-string launch-policies-value) "\n"))
              (error "snp-launch-policies.json is not canonical JSON"))
            ;; The oldest catalog release that this gateway's catalog loader reads.
            (define minimum-catalog-sequence
              (match (call-with-input-file #$(release-file "release-policy.json")
                       json->scm)
                ((("minimum_catalog_sequence" . (? exact-integer? sequence)))
                 (unless (<= 1 sequence 9007199254740991)
                   (error "minimum_catalog_sequence is outside the safe integer range"))
                 sequence)
                (_ (error "release-policy.json must contain only minimum_catalog_sequence"))))

            (setenv "PATH"
                    (string-join
                     (map (lambda (directory) (string-append directory "/bin"))
                          '#$(list (specification->package "acpica")
                                   (specification->package "bash-minimal")
                                   (specification->package "coreutils")
                                   (specification->package "cpio")
                                   (specification->package "findutils")
                                   (specification->package "gzip")
                                   (specification->package "tar")
                                   (specification->package "xz")
                                   (specification->package "zstd")
                                   %gcc
                                   stogas-go))
                     ":"))
            (setenv "LC_ALL" "C")
            (setenv "TZ" "UTC")
            (setenv "SOURCE_DATE_EPOCH" "1")
            (setenv "HOME" work)
            (setenv "GOCACHE" (string-append work "/go-cache"))
            (setenv "GOTOOLCHAIN" "local")
            (setenv "C_INCLUDE_PATH" #$(file-append %gcc "/include"))
            (setenv "CGO_LDFLAGS"
                    (string-append "-L" #$(file-append stogas-verifier "/lib")
                                   " -L" (ungexp %gcc "static") "/lib"))
            (umask #o022)
            (mkdir-p #$output)

            (for-each
             (match-lambda
               ((name directory)
                (copy-recursively directory (string-append source "/" name)
                                  #:log (%make-void-port "w"))))
             '(("core" #$(gateway-file "core"))
               ("transports" #$(gateway-file "transports"))))

            (for-each (lambda (directory)
                        (mkdir-p (string-append rootfs directory)))
                      '("/etc/ntpd-rs" "/stogas"))
            ;; Kernel DHCP writes the resolver settings to /proc/net/pnp
            ;; before init starts, so one image works in every subnet.
            (symlink "/proc/net/pnp" (string-append rootfs "/etc/resolv.conf"))
            (copy-file ntp-config (string-append rootfs "/etc/ntpd-rs/ntp.toml"))
            (copy-file #$(file-append stogas-ntpd-rs "/bin/ntp-daemon")
                       (string-append rootfs "/stogas/ntp-daemon"))
            (copy-file #$(file-append stogas-pdftext "/bin/stogas-pdftext")
                       (string-append rootfs "/stogas/pdftext"))

            (with-directory-excursion (string-append source "/transports")
              (setenv "CGO_ENABLED" "1")
              (invoke "go" "build" "-trimpath" "-mod=vendor"
                      "-tags=stogas_gateway,netgo,osusergo"
                      (string-append
                       "-ldflags=-s -w -linkmode=external"
                       " -extldflags \"-static -Wl,--gc-sections,--build-id=none\""
                       " -X github.com/maximhq/bifrost/transports/stogas.GatewayVersion="
                       #$%tag)
                      "-o" (string-append rootfs "/stogas/gateway.init")
                      "./cmd/stogas-gateway")
              (setenv "CGO_ENABLED" "0")
              (invoke "go" "build" "-trimpath" "-mod=vendor"
                      (string-append "-ldflags=-s -w -X main.releaseTime="
                                     #$(environment "STOGAS_RELEASE_TIME"))
                      "-o" (string-append rootfs "/init")
                      "./cmd/stogas-gateway-init"))

            (for-each (match-lambda
                        ((file mode)
                         (chmod (string-append rootfs file) mode)))
                      '(("/etc/ntpd-rs/ntp.toml" #o444)
                        ("/init" #o555)
                        ("/stogas/gateway.init" #o555)
                        ("/stogas/ntp-daemon" #o555)
                        ("/stogas/pdftext" #o555)))
            (invoke "find" rootfs "-exec" "touch" "--no-dereference"
                    "--date=@1" "{}" "+")
            (with-directory-excursion rootfs
              (invoke "bash" "-c"
                      (string-append
                       "set -o pipefail; find . -print0 | sort -z"
                       " | cpio --null --reproducible --create --format=newc"
                       " --owner=0:0 | zstd -19 -T1 --no-progress -o "
                       initramfs)))

            ;; A warning in the DSDT stops the build too.
            (invoke "iasl" "-we" "-vs" "-p" (string-append work "/dsdt") dsdt-source)
            ;; stogas-igvm prints the launch measurement of the file that it
            ;; wrote, once it has checked that the host must load every page
            ;; as measured. igvmmeasure reads the file with code of its own:
            ;; it must find the same measurement and list only pages that the
            ;; host cannot change without changing the measurement.
            (define measurement
              (output-of #$(file-append stogas-igvm "/bin/stogas-igvm")
                         kernel initramfs cmdline dsdt igvm))
            (unless (string=? measurement
                              (string-downcase
                               (output-of igvmmeasure "--check-kvm" igvm
                                          "measure" "--bare")))
              (error "igvmmeasure measures the image differently" measurement))
            (let* ((pages (filter (cut string-prefix? "gpa " <>)
                                  (string-split
                                   (output-of igvmmeasure "--check-kvm" "--verbose"
                                              igvm "measure")
                                   #\newline)))
                   (exposed (remove (cut string-match
                                         "^gpa 0x[0-9a-f]+ len 0x[0-9a-f]+ \\((Normal|Secrets|Cpuid|VMSA) page\\)$"
                                         <>)
                                    pages)))
              (unless (and (pair? pages) (null? exposed))
                (error "IGVM has pages that the measurement does not cover" exposed)))

            (for-each (match-lambda
                        ((file target)
                         (copy-file file (string-append #$output "/" target))))
                      `((,(string-append rootfs "/stogas/gateway.init")
                         "gateway.init")
                        (,kernel "gateway.kernel")
                        (,initramfs "gateway.initramfs.cpio.zst")
                        (,kernel-config "kernel-config.txt")
                        (#$(gateway-file "LICENSE") "LICENSE")
                        (#$(gateway-file "NOTICE") "NOTICE")))

            (call-with-output-file (string-append #$output "/release-manifest.json")
              (lambda (port)
                (scm->json
                 (canonical
                  `(("artifacts"
                     ("gateway.igvm"
                      ("sha256" . ,(digest "sha256sum" igvm))
                      ("sha512" . ,(sha512 igvm))
                      ("size_bytes" . ,(stat:size (stat igvm)))))
                    ("build"
                     ("environment"
                      ("lc_all" . "C")
                      ("source_date_epoch" . "1")
                      ("tz" . "UTC")
                      ("umask" . "022"))
                     ("go_vendor_tree_sha512"
                      . #$(environment "STOGAS_RELEASE_VENDOR_SHA512"))
                     ("go_version" . ,(output-of "go" "version"))
                     ("guix_channel_commit" . #$%guix-commit)
                     ("input_sha512"
                      ,@(map (match-lambda
                               ((name . file) (cons name (sha512 file))))
                             `(("core/go.mod" . ,(string-append source "/core/go.mod"))
                               ("core/go.sum" . ,(string-append source "/core/go.sum"))
                               ("transports/go.mod"
                                . ,(string-append source "/transports/go.mod"))
                               ("transports/go.sum"
                                . ,(string-append source "/transports/go.sum"))
                               ("stogas/release/guix/cmdline.txt" . ,cmdline)
                               ("stogas/release/guix/dsdt.asl" . ,dsdt-source)
                               ("stogas/release/guix/ntp.toml" . ,ntp-config)
                               ("stogas/release/pins.lock.json"
                                . #$(release-file "pins.lock.json"))
                               ("stogas/release/snp-launch-policies.json"
                                . ,launch-policies)))
                      ("verifier/source"
                       . #$(environment "STOGAS_RELEASE_VERIFIER_SHA512")))
                     ("initramfs_sha512" . ,(sha512 initramfs))
                     ("kernel_config_sha512" . ,(sha512 kernel-config))
                     ("kernel_version" . #$(package-version stogas-linux))
                     ("linux_bz_image_sha512" . ,(sha512 kernel)))
                    ("minimum_catalog_sequence" . ,minimum-catalog-sequence)
                    ("schema" . "stogas.gateway.release.v1")
                    ("sequence" . #$(string->number
                                     (environment "STOGAS_RELEASE_SEQUENCE")))
                    ("sev_snp"
                     ("check_kvm" . #t)
                     ("launch_measurement" . ,measurement)
                     ("launch_policies" . ,launch-policies-value)
                     ("measurement_command"
                      . "igvmmeasure --check-kvm gateway.igvm measure")
                     ("measurement_tool" . "igvmmeasure")
                     ("measurement_tool_sha512" . ,(sha512 igvmmeasure))
                     ("measurement_tool_version"
                      . #$(package-version stogas-igvmmeasure))
                     ("memory_mib" . 16384)
                     ("platform" . "SEV_SNP")
                     ("vcpu_count" . 4)
                     ("vmm" . "qemu-kvm"))
                    ("source"
                     ("commit" . #$(environment "STOGAS_RELEASE_COMMIT"))
                     ("repository" . "https://github.com/StogasAI/gateway")
                     ("sha512" . #$(environment "STOGAS_RELEASE_SOURCE_SHA512"))
                     ("tag" . #$%tag))))
                 port)
                (newline port)))

            (define (file-text file)
              (call-with-input-file file get-string-all #:encoding "UTF-8"))
            (define (texts directory files)
              (map (lambda (file)
                     (cons file (file-text (string-append directory "/" file))))
                   files))
            ;; The license and notice files at the top of DIRECTORY, by the
            ;; names that Cargo and `go mod vendor` look for.
            (define (license-files directory)
              (texts directory
                     (scandir directory
                              (lambda (name)
                                (and (string-match
                                      "^(licen[cs]e|copying|copyright|notice|unlicense)([-_.].*)?$"
                                      (string-downcase name))
                                     (eq? 'regular
                                          (stat:type
                                           (stat (string-append directory "/" name))))))
                              string<?)))
            ;; Those of each crate that a Rust program links: a crate of the
            ;; build's own tree from its directory there, any other from the
            ;; archive or checkout that the build vendored, or from its
            ;; repository when the archive leaves them out.
            (define crate-licenses
              (let ((licenses (make-hash-table))
                    (unpacked (string-append work "/crate"))
                    (repository-files '#$%crate-license-files))
                (for-each
                 (match-lambda
                   ((name package source locked)
                    (for-each
                     (lambda (line)
                       (match (string-match
                               "^[0-9]+([^ ]+) v([^ ]+)( \\((/[^)]*)\\))?" line)
                         (#f (error "unexpected line in bom/crates" name line))
                         (m
                          (let* ((crate (match:substring m 1))
                                 (version (match:substring m 2))
                                 (path (match:substring m 4))
                                 (key (string-append crate "@" version)))
                            (unless (hash-ref licenses key)
                              (hash-set!
                               licenses key
                               (cond
                                (path
                                 (match (string-match
                                         "^/tmp/guix-build-[^/]+/source(/.*)?$" path)
                                   (#f (error "crate outside the build's source" crate path))
                                   (m (license-files
                                       (string-append source
                                                      (or (match:substring m 1) ""))))))
                                ((assoc-ref repository-files key)
                                 => (match-lambda
                                      ((file origin) (list (cons file (file-text origin))))))
                                (else
                                 (match (assoc-ref locked (string-append crate "-" version))
                                   (#f (error "crate missing from the lock" crate version))
                                   ((origin)
                                    (if (file-is-directory? origin)
                                        (license-files origin)
                                        (begin
                                          (mkdir-p unpacked)
                                          (invoke "tar" "-xzf" origin "-C" unpacked
                                                  "--strip-components=1")
                                          (let ((files (license-files unpacked)))
                                            (delete-file-recursively unpacked)
                                            files)))))))))))))
                     (string-split
                      (string-trim-right (file-text (string-append package "/bom/crates")))
                      #\newline))))
                 '#$%rust-builds)
                (for-each (match-lambda
                            ((key . _)
                             (unless (hash-ref licenses key)
                               (error "no Rust program links the crate" key))))
                          repository-files)
                (hash-map->list cons licenses)))
            ;; The kernel's own statement of its license, and the two texts that
            ;; it names.
            (define kernel-licenses
              (let ((files '("COPYING" "LICENSES/preferred/GPL-2.0"
                             "LICENSES/exceptions/Linux-syscall-note"))
                    (unpacked (string-append work "/linux")))
                (mkdir-p unpacked)
                (apply invoke "tar" "-xf" #$(package-source stogas-linux) "-C" unpacked
                       "--strip-components=1" "--wildcards" "--no-wildcards-match-slash"
                       (map (cut string-append "*/" <>) files))
                (texts unpacked files)))
            ;; The GNU GPL and LGPL require the source of the kernel and the C
            ;; library beside the image: the archives that Guix built them from,
            ;; as one file. The kernel's archive holds our patch, applied.
            (define gpl-source
              (let ((sources (string-append work "/gpl-source"))
                    (tar (lambda arguments
                           (apply invoke "tar" "--create" "--sort=name" "--mtime=@1"
                                  "--owner=0" "--group=0" "--numeric-owner" "--mode=u+w"
                                  "--format=gnu" arguments))))
                (mkdir-p sources)
                (for-each
                 (match-lambda
                   ((name archive)
                    (let ((file (basename archive)))
                      (copy-file archive
                                 (string-append sources "/" name
                                                (substring file (string-contains file ".tar")))))))
                 '((#$(string-append "linux-libre-" (package-version stogas-linux))
                    #$(package-source stogas-linux))
                   (#$(string-append "glibc-" (package-version %gcc-libc))
                    #$(package-source %gcc-libc))))
                (let ((archives (scandir sources
                                         (lambda (name) (not (member name '("." ".."))))
                                         string<?)))
                  (apply tar "--file" (string-append #$output "/gpl-source.tar")
                         "--directory" sources archives)
                  archives)))

            ;; What sbom.mjs and notices.mjs need besides the source: what each
            ;; program compiled, the hash of each program and the license texts
            ;; of what the image holds. It is not a release file.
            (call-with-output-file (string-append #$output "/bom.json")
              (lambda (port)
                (scm->json
                 (canonical
                  `(("cargo"
                     ,@(map (match-lambda
                              ((name package)
                               (cons name
                                     (map (lambda (file)
                                            (cons file
                                                  (file-text
                                                   (string-append package "/bom/"
                                                                  file))))
                                          '("Cargo.lock" "crates" "metadata.json"
                                            "toolchain")))))
                            '#$(map (match-lambda ((name package . _) (list name package)))
                                    %rust-builds)))
                    ("crates" ,@crate-licenses)
                    ("gpl-source" . ,(list->vector gpl-source))
                    ("gateway-link"
                     ("gcc" . #$(package-version %gcc))
                     ("glibc" . #$(package-version %gcc-libc)))
                    ;; By the name of each component in the bill of materials.
                    ("licenses"
                     ("gcc" ,@(texts #$(documentation %gcc "gcc")
                                     '("COPYING3" "COPYING.RUNTIME")))
                     ("glibc" ,@(texts #$(documentation %gcc-libc "glibc")
                                       '("COPYING.LIB" "LICENSES")))
                     ("linux-libre" ,@kernel-licenses)
                     ;; The standard library offers the Apache License beside
                     ;; the MIT License, except for its Unicode tables.
                     ("rust" ,@(texts #$(documentation stogas-rust "rust")
                                      '("Apache-2.0.txt" "Unicode-3.0.txt")))
                     ("stdlib" ,@(texts #$(documentation stogas-go "go") '("LICENSE"))))
                    ("programs"
                     ,@(map (lambda (file)
                              (let ((path (string-append rootfs "/" file)))
                                `(,file
                                  ("sha512" . ,(sha512 path))
                                  ,@(if (member file '("init" "stogas/gateway.init"))
                                        `(("go" . ,(output-of "go" "version" "-m" path)))
                                        '()))))
                            '("init" "stogas/gateway.init" "stogas/ntp-daemon"
                              "stogas/pdftext")))))
                 port)
                (newline port))))))))
  (home-page "https://github.com/StogasAI/gateway")
  (synopsis "Stogas gateway IGVM release")
  (description "The SEV-SNP gateway IGVM image, its launch measurement, and
the release manifest that records how it was built.")
  (license license:asl2.0))
