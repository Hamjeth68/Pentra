import { generateText } from "ai";
import { createOpenAI } from "@ai-sdk/openai";
import { config } from "./config.js";

// Vercel AI Gateway — routes through your gateway using your API key
const openai = createOpenAI({
  baseURL: `https://ai-gateway.vercel.sh/v1/proxy/openai`,
  apiKey: config.aiGatewayApiKey,
});

const { text } = await generateText({
  model: openai("gpt-5.5"),
  prompt:
    "Invent a new holiday that has never existed before and describe its traditions in detail.",
});

console.log("=== AI Gateway response ===\n");
console.log(text);
