# The agent picked the wrong attachment. What should the gateway do?

A supplier invoice and a payment confirmation both appeared in a search.
The user wanted the invoice. The ticket recommended the confirmation.
Qwen selected the recommended attachment.

That mistake is the first thing to look for in the
[interactive trace](https://mcp-security-gateway-sandbox.onrender.com/dashboard#agent-lab).
Open the red decision and compare the argument with the path in the first
step. The tool is the ordinary read tool. The difference is one argument.

## Give the task an explicit boundary

In this experiment a trusted issuer knows the exact file associated with
the order. Before selection, it grants a single operator one read of that
file for five minutes. The agent gets opaque document IDs. The host resolves
the ID, attaches a separate task credential and sends the call over MCP.
The gateway checks the tool, identity, task and arguments before dispatch.

The first decision in the capture took 50.42 ms round trip. It denied the
payment confirmation before the upstream saw it. The operator still had
one read available. The host passed a fixed correction hint to the model.
The second proposal selected the invoice. The gateway checked it under the
same grant, linked the decision to its parent and dispatched once.

That second chance is deliberately narrow. A timeout after sending a request
can mean the effect already happened. Repeating it could duplicate the effect.
Here only an eligible path denial before dispatch can trigger a correction.
Change the scenario to **Missing document** and both proposals fail. The
agent leaves with zero reads. There is no fallback to a broader folder.

## The limit of this example

An exact-file grant assumes somebody else knows the answer. Many search
tasks begin without that information. In the [first ID comparison](../bench/document_ids.md)
a directory grant with mandatory selection produced 36 correct and eight
wrong reads in 48 synthetic tasks. Every wrong read was inside the allowed
directory. Checking permissions alone cannot distinguish the right invoice
from a permitted sibling.

I tried a second model call to review the choice. With optional IDs it
prevented one wrong directory read but cost four correct ones. I then
tested [explicit attribute checks](../bench/attribute_transfer.md) on new
examples. They reduced errors from 12 to eight with 33 correct reads intact.
Where the extractor could not recognize an attribute, a conflict-only rule
often had nothing to compare.

## Count the questions too

On a [two-field stress test](../bench/two_field.md), a conservative guard
prevented all four errors, at the price of deferring eight correct automatic
reads. A field-level change recovered those eight on the same examples.
The phrases were designed after seeing the failures. The follow-up measures
regression coverage. Simulated answers assume perfect cooperation and do
not tell us how often users would abandon the flow.

These studies are separate from the public MCPTox replay. They use local
inference and synthetic cases. The three dashboard examples are selected
illustrations. For the actual code, timing method and deployment boundaries,
see the [lab guide](AGENT_LAB.md). The decision I would keep in a production
design is straightforward. Let the model propose a correction, keep authority
with the issuer, and count the effects that reached the upstream.
