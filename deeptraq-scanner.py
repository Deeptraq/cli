#!/usr/bin/env python3
import os
import sys
import json
import asyncio
import logging
import re
import argparse
import shutil
import fnmatch
from urllib import request, error

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger("deeptraq-scanner")

# Default Configuration
DEFAULT_HOST_URL = "http://98.70.32.43:8080/traqez/a/account/api/dependencies"
DEFAULT_EXCLUSIONS = [
    "**/templates/**", "**/tests/**", "**/node_modules/**", 
    "templates/**", "templates/*.html", "templates/*.htm", 
    "**/lib/**", "core/templates.js", "core/reports.js",
    "**/.git/**", "**/.idea/**", "**/.vscode/**", "**/__pycache__/**",
    "**/venv/**", "**/env/**", "**/.env"
]

class Config:
    def __init__(self, args, project_path):
        self.project_path = project_path
        self.properties = self._load_properties_file()
        self.env = os.environ
        
        # Determine API Key (Args > Env DEEPTRAQ_API_KEY > Env API_KEYS > Properties > None)
        self.api_key = (
            args.api_key or 
            self.env.get("DEEPTRAQ_API_KEY") or 
            self.env.get("API_KEYS") or 
            self.properties.get("api_key")
        )
        # Handle case where keys are quoted in properties file
        if self.api_key:
            self.api_key = self.api_key.strip('"\'')

        # Determine Host URL
        self.host_url = (
            args.host_url or 
            self.env.get("DEEPTRAQ_HOST_URL") or 
            self.properties.get("host_url") or 
            DEFAULT_HOST_URL
        )

        # Determine Project Key
        self.project_key = (
            self.properties.get("projectKey") or 
            os.path.basename(os.path.abspath(project_path))
        )

        # Exclusions
        self.exclusions = list(DEFAULT_EXCLUSIONS)
        
        # Check ignoreDefaultExclusions
        ignore_default = (self.properties.get("ignoreDefaultExclusions", "false").lower() == "true")
        if ignore_default:
            self.exclusions = []
        
        # Add user provided exclusions
        user_exclusions = self.properties.get("exclusions", "")
        if user_exclusions:
            for excl in user_exclusions.split(","):
                excl = excl.strip()
                if excl:
                    self.exclusions.append(excl)

        self.sca_enabled = (self.properties.get("sca", "true").lower() == "true")

    def _load_properties_file(self):
        props = {}
        prop_path = os.path.join(self.project_path, "codescan.properties")
        if os.path.exists(prop_path):
            print("codescan.properties found")
            try:
                with open(prop_path, 'r') as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#") and "=" in line:
                            key, value = line.split("=", 1)
                            # Remove inline comments like // Optional...
                            if "//" in value:
                                value = value.split("//")[0]
                            props[key.strip()] = value.strip()
            except Exception as e:
                logger.warning(f"Failed to load codescan.properties: {e}")
        
        # Also try to load .env manually if python-dotenv is not available/used, just for local dev convenience
        env_path = os.path.join(self.project_path, ".env")
        if os.path.exists(env_path):
             try:
                with open(env_path, 'r') as f:
                    for line in f:
                        line = line.strip()
                        if line and not line.startswith("#") and "=" in line:
                            key, value = line.split("=", 1)
                            # Only set if not already in system env to simulate loading
                            if key.strip() == "API_KEYS" and "API_KEYS" not in os.environ:
                                os.environ["API_KEYS"] = value.strip()
             except: 
                 pass

        return props

class GitHubRepoScanner:
    def __init__(self, repo_path, config):
        self.repo_path = repo_path
        self.config = config
        self.package_files = {
            "DPKG": [], "RPM": [], "APK": [], "NPM": [], "PIP": [], "PipLock": [],
            "Poetry": [], "Gem": [], "JavaMaven": [], "JavaGradle": [], "JavaJar": [],
            "DotNetCsproj": [], "DotNetPackagesConfig": [], "DotNetAssets": [],
            "GoMod": [], "GoSum": [], "RustToml": [], "RustLock": [], 
            "SwiftPackage": [], "SwiftResolved": [], "HexMix": [], "HexLock": [],
            "PubSpec": [], "PubLock": [], "PackagistComposer": [], "PackagistLock": [],
            "GitHubWorkflows": [],
        }

    def is_excluded(self, file_path):
        rel_path = os.path.relpath(file_path, self.repo_path)
        # Normalize to forward slashes for matching
        rel_path = rel_path.replace(os.path.sep, '/')
        
        for pattern in self.config.exclusions:
            if fnmatch.fnmatch(rel_path, pattern):
                return True
        return False

    async def getall_packages(self):
        try:
            # Scan for package files
            await self.scan_directory(self.repo_path)
            # Parse all package managers
            packages = await self.scan_all_package_managers_from_files()

            # Remove entries with no libraries in ANY file
            filtered_packages = {}
            for pkg_manager, value in packages.items():
                if not value:
                    continue

                if "libraries" in value:
                    if value["libraries"]:
                        filtered_packages[pkg_manager] = value
                else:
                    has_libraries = False
                    for v in value.values():
                        if v and v.get("libraries"):
                            has_libraries = True
                            break
                    if has_libraries:
                        filtered_packages[pkg_manager] = value

            package_list = []

            # Flatten all ecosystems correctly
            for pkg_manager, data in filtered_packages.items():
                if "libraries" in data:
                    for library, version in data["libraries"].items():
                        package_list.append({
                            "library": library,
                            "version": version,
                            "pkg_manager": pkg_manager,
                            "filepath": data["filepath"],
                            "manifest": data["manifest"],
                        })
                    continue

                for file_path, details in data.items():
                    if not details or not details.get("libraries"):
                        continue

                    filepath = details["filepath"]
                    manifest = details["manifest"]
                    libraries = details["libraries"]

                    for library, version in libraries.items():
                        existing = next((p for p in package_list if p["library"] == library and p["version"] == version and p["pkg_manager"] == pkg_manager), None)

                        if existing:
                            if not isinstance(existing["filepath"], list):
                                existing["filepath"] = [existing["filepath"]]
                            if filepath not in existing["filepath"]:
                                existing["filepath"].append(filepath)
                        else:
                            package_list.append({
                                "library": library,
                                "version": version,
                                "pkg_manager": pkg_manager,
                                "filepath": filepath,
                                "manifest": manifest,
                            })

            return package_list
        except Exception as error:
            logger.error(f"Error Parsing the git repository for packages: {error}")
            raise error

    async def scan_directory(self, root_path):
        for root, dirs, files in os.walk(root_path):
            # Prune excluded directories to speed up walk
            dirs[:] = [d for d in dirs if not self.is_excluded(os.path.join(root, d))]
            
            for file in files:
                file_path = os.path.join(root, file)
                if not self.is_excluded(file_path):
                    await self.classify_file(file_path, root_path)

    async def classify_file(self, file_path, root_path):
        basename = os.path.basename(file_path)
        relative_path = os.path.relpath(file_path, root_path)
        extension = os.path.splitext(basename)[1].lower()

        try:
            # System package managers
            if basename == "status" and "var/lib/dpkg/" in relative_path:
                self.package_files["DPKG"].append(file_path)
                return
            if basename == "Packages" and "var/lib/rpm/" in relative_path:
                self.package_files["RPM"].append(file_path)
                return
            if basename == "db" and "lib/apk/" in relative_path:
                self.package_files["APK"].append(file_path)
                return

            fixed_names = {
                "go.mod": "GoMod", "go.sum": "GoSum",
                "Cargo.toml": "RustToml", "Cargo.lock": "RustLock",
                "Package.swift": "SwiftPackage", "Package.resolved": "SwiftResolved",
                "mix.exs": "HexMix", "mix.lock": "HexLock",
                "pubspec.yaml": "PubSpec", "pubspec.yml": "PubSpec", "pubspec.lock": "PubLock",
                "composer.json": "PackagistComposer", "composer.lock": "PackagistLock",
                "Pipfile.lock": "PipLock", "poetry.lock": "Poetry",
                "Gemfile.lock": "Gem", "packages.config": "DotNetPackagesConfig",
                "project.assets.json": "DotNetAssets",
            }

            if basename in fixed_names:
                self.package_files[fixed_names[basename]].append(file_path)
                return

            if extension == ".json":
                await self.classify_json_file(file_path)
            elif extension == ".xml":
                await self.classify_xml_file(file_path)
            elif extension == ".txt":
                await self.classify_text_file(file_path)
            elif extension == ".gradle":
                if basename.startswith("build."):
                    self.package_files["JavaGradle"].append(file_path)
            elif extension == ".kts":
                if basename == "build.gradle.kts":
                    self.package_files["JavaGradle"].append(file_path)
            elif extension in [".csproj", ".vbproj", ".fsproj"]:
                self.package_files["DotNetCsproj"].append(file_path)
            elif extension in [".jar", ".war"]:
                self.package_files["JavaJar"].append(file_path)
            elif extension in [".yml", ".yaml"]:
                await self.classify_yaml_file(file_path, relative_path)
            elif extension == ".toml":
                await self.classify_toml_file(file_path)
        except Exception as error:
            logger.warning(f"Warning: Could not classify file {file_path}: {error}")

    async def classify_json_file(self, file_path):
        try:
            with open(file_path, "r", encoding="utf8") as f:
                data = json.load(f)
            if data.get("name") and (data.get("dependencies") or data.get("devDependencies") or data.get("scripts")):
                self.package_files["NPM"].append(file_path)
                return
            if data.get("version") and data.get("targets") and data.get("libraries"):
                self.package_files["DotNetAssets"].append(file_path)
                return
            if data.get("_meta") and data["_meta"].get("requires") and (data.get("default") or data.get("develop")):
                self.package_files["PipLock"].append(file_path)
                return
            if data.get("pins") and isinstance(data["pins"], list):
                self.package_files["SwiftResolved"].append(file_path)
                return
            if data.get("packages") or data.get("packages-dev"):
                self.package_files["PackagistLock"].append(file_path)
                return
            if data.get("require") or data.get("require-dev") or data.get("type") == "library" or data.get("type") == "project":
                self.package_files["PackagistComposer"].append(file_path)
                return
        except Exception:
            pass

    async def classify_xml_file(self, file_path):
        try:
            with open(file_path, "r", encoding="utf8") as f:
                content = f.read()
            basename = os.path.basename(file_path)
            if ("<project" in content and "<dependencies>" in content) or basename == "pom.xml":
                self.package_files["JavaMaven"].append(file_path)
                return
            if "<packages>" in content and "<package " in content:
                self.package_files["DotNetPackagesConfig"].append(file_path)
                return
            if "<Project" in content and "PackageReference" in content:
                self.package_files["DotNetCsproj"].append(file_path)
                return
        except Exception:
            pass

    async def classify_text_file(self, file_path):
        try:
            with open(file_path, "r", encoding="utf8") as f:
                content = f.read()
            basename = os.path.basename(file_path).lower()
            if self.is_python_requirements_file(content, basename):
                self.package_files["PIP"].append(file_path)
                return
        except Exception:
            pass

    async def classify_yaml_file(self, file_path, relative_path):
        try:
            with open(file_path, "r", encoding="utf8") as f:
                content = f.read()
            basename = os.path.basename(file_path)
            if ".github/workflows/" in relative_path:
                self.package_files["GitHubWorkflows"].append(file_path)
                return
            if basename.startswith("pubspec.") and ("dependencies:" in content or "dev_dependencies:" in content):
                self.package_files["PubSpec"].append(file_path)
                return
        except Exception:
            pass

    async def classify_toml_file(self, file_path):
        try:
            with open(file_path, "r", encoding="utf8") as f:
                content = f.read()
            basename = os.path.basename(file_path)
            if basename == "Cargo.toml" or "[dependencies]" in content:
                self.package_files["RustToml"].append(file_path)
                return
            if "[tool.poetry]" in content or "[build-system]" in content:
                self.package_files["Poetry"].append(file_path)
                return
        except Exception:
            pass

    def is_python_requirements_file(self, content, basename):
        requirement_patterns = ["requirement", "req", "dependencies", "deps", "pip", "python", "dev", "prod", "test"]
        matches_naming = any(pattern in basename for pattern in requirement_patterns)
        if not matches_naming:
            return False
        
        lines = [line.strip() for line in content.split("\n") if line.strip() and not line.strip().startswith("#")]
        if not lines:
            return False
            
        package_patterns = [
            r"^[a-zA-Z0-9_.\-]+([<>=!~]=?[a-zA-Z0-9_.\-]*)?$",
            r"^[a-zA-Z0-9_.\-]+$",
            r"^-e\s+", r"^--", r"^https?:\/\/", r"^git\+"
        ]
        
        valid_lines = 0
        for line in lines[:10]:
            if any(re.match(pattern, line) for pattern in package_patterns):
                valid_lines += 1
        return valid_lines / min(10, len(lines)) > 0.6

    async def scan_all_package_managers_from_files(self):
        # Simplified for brevity, same parsing logic as before
        results = {
            "dpkg": {}, "rpm": {}, "apk": {}, "npm": {}, "PyPI": {}, "RubyGems": {},
            "Maven": {}, "java-gradle": {}, "java-jar": {}, "NuGet": {}, "Go": {},
            "crates.io": {}, "SwiftURL": {}, "Hex": {}, "Pub": {}, "Packagist": {},
            "Github Actions": {},
        }
        
        # Mappers
        await self._process_files(self.package_files["DPKG"], results["dpkg"], self.parse_dpkg)
        await self._process_files(self.package_files["RPM"], results["rpm"], self.parse_rpm)
        await self._process_files(self.package_files["APK"], results["apk"], self.parse_apk)
        await self._process_files(self.package_files["NPM"], results["npm"], self.parse_npm_file)
        await self._process_files(self.package_files["PIP"], results["PyPI"], self.parse_pip_requirements)
        await self._process_files(self.package_files["PipLock"], results["PyPI"], self.parse_pipfile_lock)
        await self._process_files(self.package_files["Poetry"], results["PyPI"], self.parse_poetry_lock)
        await self._process_files(self.package_files["Gem"], results["RubyGems"], self.parse_gemfile_lock)
        await self._process_files(self.package_files["JavaMaven"], results["Maven"], self.parse_pom_xml)
        await self._process_files(self.package_files["JavaGradle"], results["java-gradle"], self.parse_gradle_build)
        await self._process_files(self.package_files["JavaJar"], results["java-jar"], self.parse_jar_file)
        await self._process_files(self.package_files["DotNetCsproj"], results["NuGet"], self.parse_csproj)
        await self._process_files(self.package_files["DotNetPackagesConfig"], results["NuGet"], self.parse_packages_config)
        await self._process_files(self.package_files["DotNetAssets"], results["NuGet"], self.parse_dotnet_assets)
        await self._process_files(self.package_files["GoMod"], results["Go"], self.parse_go_mod)
        await self._process_files(self.package_files["GoSum"], results["Go"], self.parse_go_sum)
        await self._process_files(self.package_files["RustToml"], results["crates.io"], self.parse_cargo_toml)
        await self._process_files(self.package_files["RustLock"], results["crates.io"], self.parse_cargo_lock)
        await self._process_files(self.package_files["SwiftPackage"], results["SwiftURL"], self.parse_swift_package)
        await self._process_files(self.package_files["SwiftResolved"], results["SwiftURL"], self.parse_swift_resolved)
        await self._process_files(self.package_files["HexMix"], results["Hex"], self.parse_hex_mix)
        await self._process_files(self.package_files["HexLock"], results["Hex"], self.parse_hex_lock)
        await self._process_files(self.package_files["PubSpec"], results["Pub"], self.parse_pub_spec)
        await self._process_files(self.package_files["PubLock"], results["Pub"], self.parse_pub_lock)
        await self._process_files(self.package_files["PackagistComposer"], results["Packagist"], self.parse_composer_json)
        await self._process_files(self.package_files["PackagistLock"], results["Packagist"], self.parse_composer_lock)
        await self._process_files(self.package_files["GitHubWorkflows"], results["Github Actions"], self.parse_github_workflow)

        return results

    async def _process_files(self, files, results_dict, parser_func):
        for file_path in files:
            results_dict[file_path] = {
                "filepath": file_path,
                "manifest": os.path.basename(file_path),
                "libraries": await parser_func(file_path),
            }

    # -- Parsers (Copying previous implementation) --
    async def parse_npm_file(self, file_path):
        result = {}
        try:
            with open(file_path, "r", encoding="utf8") as f:
                pkg = json.load(f)
            if "dependencies" in pkg: result.update(pkg["dependencies"])
            if "devDependencies" in pkg: result.update(pkg["devDependencies"])
        except Exception: pass
        return result

    async def parse_pip_requirements(self, file_path):
        result = {}
        try:
            with open(file_path, "r", encoding="utf8") as f: data = f.read()
            lines = data.split("\n")
            operators = ["==", ">=", "<=", "!=", "~="]
            valid_line = re.compile(r"^[a-zA-Z0-9_.\-]+([<>=!~]=?[a-zA-Z0-9_.\-]*)?$")
            for line in lines:
                trimmed = line.strip()
                if not trimmed or trimmed.startswith("#") or not valid_line.match(trimmed): continue
                for op in operators:
                    if op in trimmed:
                        parts = trimmed.split(op, 1)
                        if len(parts) == 2 and parts[0].strip() and parts[1].strip():
                            result[parts[0].strip()] = parts[1].strip()
                            break
        except Exception: pass
        return result

    async def parse_pipfile_lock(self, file_path):
        result = {}
        try:
            with open(file_path, "r", encoding="utf8") as f: lock = json.load(f)
            if "default" in lock:
                for k,v in lock["default"].items(): 
                    if "version" in v: result[k] = v["version"].replace("==", "")
            if "develop" in lock:
                for k,v in lock["develop"].items():
                    if "version" in v: result[k] = v["version"].replace("==", "")
        except Exception: pass
        return result

    async def parse_poetry_lock(self, file_path):
        result = {}
        try:
            with open(file_path, "r", encoding="utf8") as f: data = f.read()
            lines = data.split("\n")
            name = version = ""
            in_pkg = False
            for line in lines:
                if line.startswith("[[package]]"): in_pkg = True; name = version = ""; continue
                if in_pkg:
                    if line.startswith("name = "): name = line[7:].replace("'", "").replace('"', "").strip()
                    elif line.startswith("version = "): version = line[10:].replace("'", "").replace('"', "").strip()
                    elif line == "" and name and version: result[name] = version; in_pkg = False
            if in_pkg and name and version: result[name] = version
        except Exception: pass
        return result

    async def parse_gemfile_lock(self, file_path):
        result = {}
        try:
            with open(file_path, "r", encoding="utf8") as f: data = f.read()
            in_specs = False
            for line in data.split("\n"):
                if line.startswith("GEM"): in_specs = True
                elif in_specs and line.startswith("  ") and "(" in line and ")" in line:
                    parts = line.strip().split(" ", 1)
                    if len(parts) == 2: result[parts[0]] = parts[1].replace("(", "").replace(")", "").strip()
                elif in_specs and line == "": in_specs = False
        except Exception: pass
        return result

    async def parse_pom_xml(self, file_path):
        result = {}
        try:
            with open(file_path, "r", encoding="utf8") as f: data = f.read()
            for match in re.finditer(r"<dependency>[\s\S]*?<groupId>(.*?)<\/groupId>[\s\S]*?<artifactId>(.*?)<\/artifactId>[\s\S]*?<version>(.*?)<\/version>[\s\S]*?<\/dependency>", data):
                result[f"{match.group(1)}:{match.group(2)}"] = match.group(3)
        except Exception: pass
        return result

    async def parse_gradle_build(self, file_path):
        result = {}
        try:
            with open(file_path, "r", encoding="utf8") as f: data = f.read()
            for match in re.finditer(r"['\"]([.\w-]+):([.\w-]+):([.\w-]+)['\"]", data):
                result[f"{match.group(1)}:{match.group(2)}"] = match.group(3)
        except Exception: pass
        return result

    async def parse_jar_file(self, file_path): return {os.path.basename(file_path): "unknown"}

    async def parse_csproj(self, file_path):
        result = {}
        try:
            with open(file_path, "r", encoding="utf8") as f: data = f.read()
            for match in re.finditer(r'<PackageReference[^>]*Include="([^"]+)"[^>]*Version="([^"]+)"', data):
                result[match.group(1)] = match.group(2)
        except Exception: pass
        return result

    async def parse_packages_config(self, file_path):
        result = {}
        try:
            with open(file_path, "r", encoding="utf8") as f: data = f.read()
            for match in re.finditer(r'<package[^>]*id="([^"]+)"[^>]*version="([^"]+)"', data):
                result[match.group(1)] = match.group(2)
        except Exception: pass
        return result

    async def parse_dotnet_assets(self, file_path):
        result = {}
        try:
            with open(file_path, "r", encoding="utf8") as f: assets = json.load(f)
            if "libraries" in assets:
                for k,v in assets["libraries"].items():
                    if "version" in v: result[k] = v["version"]
        except Exception: pass
        return result

    async def parse_go_mod(self, file_path):
        result = {}
        try:
            with open(file_path, "r", encoding="utf8") as f: lines = f.read().split("\n")
            for line in lines:
                if line.startswith("require ") or line.startswith("\trequire "):
                    parts = line.replace("\t", "").replace("require ", "").replace("(", "").replace(")", "").strip().split()
                    if len(parts) >= 2: result[parts[0]] = parts[1]
        except Exception: pass
        return result

    async def parse_go_sum(self, file_path):
        result = {}
        try:
            with open(file_path, "r", encoding="utf8") as f: lines = f.read().split("\n")
            for line in lines:
                parts = line.split()
                if len(parts) >= 2: result[parts[0]] = parts[1]
        except Exception: pass
        return result

    async def parse_cargo_toml(self, file_path):
        result = {}
        try:
            with open(file_path, "r", encoding="utf8") as f: lines = f.read().split("\n")
            in_deps = False
            for line in lines:
                if line.startswith("[dependencies]"): in_deps = True; continue
                if in_deps:
                    if line.startswith("["): in_deps = False; continue
                    parts = line.split("=", 1)
                    if len(parts) == 2: result[parts[0].strip()] = parts[1].strip().replace("'", "").replace('"', "")
        except Exception: pass
        return result

    async def parse_cargo_lock(self, file_path):
        result = {}
        try:
            with open(file_path, "r", encoding="utf8") as f: lines = f.read().split("\n")
            name = version = ""
            for line in lines:
                if line.startswith("name = "): name = line[7:].replace("'", "").replace('"', "").strip()
                elif line.startswith("version = "): version = line[10:].replace("'", "").replace('"', "").strip()
                elif line == "" and name and version: result[name] = version; name = version = ""
            if name and version: result[name] = version
        except Exception: pass
        return result

    async def parse_swift_package(self, file_path):
        result = {}
        try:
            with open(file_path, "r", encoding="utf8") as f: data = f.read()
            for match in re.finditer(r'url:\s*"([^"]+)"', data):
                url = match.group(1)
                name = url.split("/")[-1].replace(".git", "") or url
                result[name] = "latest"
        except Exception: pass
        return result

    async def parse_swift_resolved(self, file_path):
        result = {}
        try:
            with open(file_path, "r", encoding="utf8") as f: resolved = json.load(f)
            if "pins" in resolved:
                for pin in resolved["pins"]:
                    if pin.get("package") and pin.get("state") and pin["state"].get("version"):
                        result[pin["package"]] = pin["state"]["version"]
        except Exception: pass
        return result

    async def parse_hex_mix(self, file_path):
        result = {}
        try:
            with open(file_path, "r", encoding="utf8") as f: data = f.read()
            for match in re.finditer(r'\{\s*:([^,\s]+)\s*,\s*"([^"]+)"', data):
                result[match.group(1)] = match.group(2)
        except Exception: pass
        return result

    async def parse_hex_lock(self, file_path):
        result = {}
        try:
            with open(file_path, "r", encoding="utf8") as f: data = f.read()
            for match in re.finditer(r'"([^"]+)":\s*\{[^}]*version:\s*"([^"]+)"', data):
                result[match.group(1)] = match.group(2)
        except Exception: pass
        return result

    async def parse_pub_spec(self, file_path):
        result = {}
        try:
            with open(file_path, "r", encoding="utf8") as f: lines = f.read().split("\n")
            in_deps = False
            for line in lines:
                if line.strip() == "dependencies:" or line.strip() == "dev_dependencies:": in_deps = True; continue
                if in_deps:
                    if re.match(r"^\w", line) and not line.startswith(" "): in_deps = False; continue
                    match = re.match(r"^\s+([^:]+):\s*(.+)$", line)
                    if match: result[match.group(1).strip()] = match.group(2).strip().replace("'", "").replace('"', "").replace("^", "")
        except Exception: pass
        return result

    async def parse_pub_lock(self, file_path):
        result = {}
        try:
            with open(file_path, "r", encoding="utf8") as f: lines = f.read().split("\n")
            current_package = ""
            for line in lines:
                trimmed = line.strip()
                if trimmed.endswith(":") and " " not in trimmed: current_package = trimmed[:-1]
                elif current_package and trimmed.startswith("version:"):
                    result[current_package] = trimmed[8:].strip().replace("'", "").replace('"', "")
                    current_package = ""
        except Exception: pass
        return result

    async def parse_composer_json(self, file_path):
        result = {}
        try:
            with open(file_path, "r", encoding="utf8") as f: c = json.load(f)
            if "require" in c: result.update(c["require"])
            if "require-dev" in c: result.update(c["require-dev"])
        except Exception: pass
        return result

    async def parse_composer_lock(self, file_path):
        result = {}
        try:
            with open(file_path, "r", encoding="utf8") as f: lock = json.load(f)
            if "packages" in lock:
                for pkg in lock["packages"]:
                    if pkg.get("name") and pkg.get("version"): result[pkg["name"]] = pkg["version"]
            if "packages-dev" in lock:
                for pkg in lock["packages-dev"]:
                    if pkg.get("name") and pkg.get("version"): result[pkg["name"]] = pkg["version"]
        except Exception: pass
        return result

    async def parse_github_workflow(self, file_path):
        result = {}
        try:
            with open(file_path, "r", encoding="utf8") as f: data = f.read()
            for match in re.finditer(r'uses:\s*["\']?([^"\'\s@]+(?:\/[^"\'\s@]+)*)@([^"\'\s]+)["\']?', data):
                result[match.group(1)] = match.group(2)
        except Exception: pass
        return result
    
    async def parse_dpkg(self, file_path):
        result = {}
        try:
            with open(file_path, "r", encoding="utf8") as f: data = f.read()
            for block in data.split("\n\n"):
                lines = block.split("\n")
                name = version = ""
                for line in lines:
                    if line.startswith("Package:"): name = line[8:].strip()
                    elif line.startswith("Version:"): version = line[8:].strip()
                if name and version: result[name] = version
        except Exception: pass
        return result

    async def parse_rpm(self, file_path): return {"rpm-packages": "detected"}

    async def parse_apk(self, file_path):
        result = {}
        try:
            with open(file_path, "r", encoding="utf8") as f: data = f.read()
            for block in data.split("\n\n"):
                lines = block.split("\n")
                name = version = ""
                for line in lines:
                    if line.startswith("P:"): name = line[2:].strip()
                    elif line.startswith("V:"): version = line[2:].strip()
                if name and version: result[name] = version
        except Exception: pass
        return result


async def send_to_server(payload, config):
    headers = {
        "Content-Type": "application/json",
        "x-api-key": config.api_key
    }
    
    data = json.dumps(payload).encode('utf-8')
    req = request.Request(config.host_url, data=data, headers=headers, method='POST')
    
    try:
        with request.urlopen(req) as response:
            logger.info(f"Server Response ({response.status}): {response.read().decode('utf-8')}")
    except error.HTTPError as e:
        logger.error(f"HTTP Error {e.code}: {e.read().decode()}")
    except error.URLError as e:
        logger.error(f"URL Error: {e.reason}")
    except Exception as e:
        logger.error(f"Connection error: {e}")


def install_tool():
    try:
        destination = "/usr/local/bin/deeptraq-scanner"
        current_file = os.path.abspath(__file__)
        shutil.copy2(current_file, destination)
        os.chmod(destination, 0o755)
        print(f"Successfully installed to {destination}")
    except PermissionError:
        print("Error: Permission denied. Please run with sudo.")
        print("Example: sudo ./deeptraq-scanner.py install")
    except Exception as e:
        print(f"Error installing tool: {e}")

def uninstall_tool():
    try:
        destination = "/usr/local/bin/deeptraq-scanner"

        if not os.path.exists(destination):
            print("Tool is not installed.")
            return

        os.remove(destination)
        print(f"Successfully uninstalled from {destination}")

    except PermissionError:
        print("Error: Permission denied. Please run with sudo.")
        print("Example: sudo deeptraq-scanner uninstall")

    except Exception as e:
        print(f"Error uninstalling tool: {e}")


async def main():
    parser = argparse.ArgumentParser(description="Deeptraq CLI - Scan and track dependencies")
    
    # We use a trick to allow both "install" command and "path" argument
    # If the first argument is "install", we run install. Otherwise we treat args as scan options.
    
    if len(sys.argv) > 1 and sys.argv[1] == "install":
        install_tool()
        return
    
    if len(sys.argv) > 1 and sys.argv[1] == "uninstall":
        uninstall_tool()
        return

    parser.add_argument("path", nargs="?", default=".", help="Path to scan")
    parser.add_argument("--api-key", help="API Key for Deeptraq server")
    parser.add_argument("--host-url", help="Deeptraq server URL")
    
    args = parser.parse_args()
    
    target_path = os.path.abspath(args.path)
    
    config = Config(args, target_path)
    
    if not config.api_key:
        logger.error("API Key is required. Provide via --api-key, environment variable DEEPTRAQ_API_KEY, or codescan.properties.")
        return

    logger.info(f"Scanning directory: {target_path}")
    logger.info(f"Project Key: {config.project_key}")
    logger.info(f"Host URL: {config.host_url}")
    
    if not config.sca_enabled:
         logger.info("SCA scan disabled by configuration.")
         return

    scanner = GitHubRepoScanner(target_path, config)
    
    try:
        packages = await scanner.getall_packages()

        # print("Packages found:", packages)
        
        # Sanitize filepaths to be relative
        for pkg in packages:
            if "filepath" in pkg:
                if isinstance(pkg["filepath"], list):
                     pkg["filepath"] = [os.path.relpath(p, target_path) for p in pkg["filepath"]]
                else:
                    pkg["filepath"] = os.path.relpath(pkg["filepath"], target_path)
                    if not pkg["filepath"].startswith("./") and not pkg["filepath"].startswith("../"):
                        pkg["filepath"] = "./" + pkg["filepath"]

        payload = {
            "success": True,
            "projectKey": config.project_key,
            "data": packages
        }
        
        # Save results locally
        with open("scan_results.json", "w") as f:
            json.dump(payload, f, indent=2)
        logger.info("Results saved to scan_results.json")

        # Send to server
        logger.info("Sending results to server...")
        await send_to_server(payload, config)
        
    except Exception as e:
        logger.error(f"An error occurred: {e}")

if __name__ == "__main__":
    asyncio.run(main())
