// UI/gameplay XML: XMLDocument::Set (in-tree TinyXML parser), then the accessors UI code uses to
// walk the tree (NavigateToNode, Read*/ReadAttrib*, GetNodesNum).
#include "fuzz_common.h"
#include "xrCore/XML/XMLDocument.hpp"

static void walk(XMLDocument& doc, XML_NODE node, int depth)
{
    if (!node || depth > 32)
        return;
    for (XML_NODE child = node->FirstChild(); child; child = child->NextSibling())
    {
        pcstr name = child->Value();
        (void)doc.Read(child, nullptr);
        (void)doc.ReadAttrib(child, "id", nullptr);
        (void)doc.ReadAttribInt(child, "x", 0);
        (void)doc.ReadAttribFlt(child, "y", 0.f);
        if (name && *name)
            (void)doc.GetNodesNum(node, name);
        walk(doc, child, depth + 1);
    }
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    xray_fuzz_init();
    std::string s(reinterpret_cast<const char*>(data), size);
    return xray_fuzz_run([&] {
        XMLDocument doc;
        doc.Set(s.c_str(), false);
        XML_NODE root = doc.GetRoot();
        walk(doc, root, 0);
        if (root)
            (void)doc.NavigateToNode("window:background", 0);
    });
}
