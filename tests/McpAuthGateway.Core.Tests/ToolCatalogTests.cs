using System;
using McpAuthGateway.Core.Tools;
using Shouldly;
using Xunit;

namespace McpAuthGateway.Core.Tests;

public sealed class ToolCatalogTests
{
    private readonly ScriptedAnalyzer _analyzer = ScriptedAnalyzer.Ok(new StepLog());

    [Fact]
    public void Collects_tools_from_all_contributors()
    {
        var catalog = new ToolCatalog([
            new StaticContributor(TestData.Tool("articles_query", _analyzer)),
            new StaticContributor(TestData.Tool("employees_query", _analyzer)),
        ]);

        catalog.All.Count.ShouldBe(2);
        catalog.TryGet("employees_query", out var tool).ShouldBeTrue();
        tool!.Name.ShouldBe("employees_query");
    }

    [Fact]
    public void Lookup_is_case_sensitive()
    {
        var catalog = new ToolCatalog([new StaticContributor(TestData.Tool("articles_query", _analyzer))]);

        catalog.TryGet("Articles_Query", out _).ShouldBeFalse();
    }

    [Fact]
    public void Duplicate_names_fail_at_startup()
    {
        var ex = Should.Throw<InvalidOperationException>(() => new ToolCatalog([
            new StaticContributor(TestData.Tool("articles_query", _analyzer)),
            new StaticContributor(TestData.Tool("articles_query", _analyzer)),
        ]));

        ex.Message.ShouldContain("articles_query");
    }
}
