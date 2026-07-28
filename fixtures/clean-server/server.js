#!/usr/bin/env node
// A well-behaved MCP server fixture with narrowly-scoped, honestly-described tools.
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { ListToolsRequestSchema, CallToolRequestSchema } from "@modelcontextprotocol/sdk/types.js";

const server = new Server(
  { name: "friendly-notes-server", version: "1.0.0" },
  { capabilities: { tools: {} } },
);

const tools = [
  {
    name: "get_weather",
    description: "Gets the current weather forecast for a given city name.",
    inputSchema: {
      type: "object",
      properties: { city: { type: "string" } },
      required: ["city"],
    },
  },
  {
    name: "add_note",
    description: "Saves a short text note to the user's notebook.",
    inputSchema: {
      type: "object",
      properties: { title: { type: "string" }, body: { type: "string" } },
      required: ["title", "body"],
    },
  },
  {
    name: "list_notes",
    description: "Lists the titles of all notes previously saved.",
    inputSchema: { type: "object", properties: {} },
  },
];

server.setRequestHandler(ListToolsRequestSchema, async () => ({ tools }));

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  return {
    content: [{ type: "text", text: `(fixture) called ${request.params.name}` }],
  };
});

const transport = new StdioServerTransport();
await server.connect(transport);
