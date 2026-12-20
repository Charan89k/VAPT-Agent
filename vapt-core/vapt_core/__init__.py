"""vapt_core: one target-agnostic VAPT agent core.

A target profile (YAML) lists one or more typed components (web_app first;
windows_exe / android_apk / docker_service are to be ported from the existing
testbed agents). The core loads the profile, enforces scope, runs the plugin
for each component type, records findings at confidence=Detected only, keeps
coverage separate from findings, and leaves confirmation to a named human.
"""
__version__ = "0.1.0"
