"""Hardened local web dashboard and REST API package for TRACELINE."""

from web.server import TracelineServer, start_server

__all__ = ["TracelineServer", "start_server"]
