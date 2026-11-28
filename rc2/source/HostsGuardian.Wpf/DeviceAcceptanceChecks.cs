using System.IO;
using System.Text.Json.Nodes;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using DesignPrototype.Engine;

namespace DesignPrototype;

public sealed partial class PrototypeWindow
{
    internal async Task RunDeviceAcceptanceChecks(string output,Action<string,bool> check)
    {
        await RunDeviceDetailsPresentationChecks(output,check);
        var before=await userSession!.Call("/v2/policy");
        var bindingBefore=await userSession.Call("/v2/bindings");
        var id=Json.S(Json.A(Json.P(before,"policy"),"devices")[0],"deviceId")!;
        var key="registry:"+id;
        var registered=EngineData.Devices.Single(r=>r.Key==key);
        EngineGrid!.SelectedItem=registered;
        ShowDeviceDetails(registered);
        UpdateLayout();await Task.Delay(100);
        Button Find(string name)=>Descendants(Surface).OfType<Button>().Single(b=>AutomationProperties.GetAutomationId(b)==name);
        Find("EditDeviceCategory").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        UpdateLayout();await Task.Delay(100);
        var category=Descendants(Surface).OfType<ComboBox>().Single(c=>AutomationProperties.GetAutomationId(c)=="DeviceCategoryChoice");
        category.SelectedValue="Laptop";Find("SaveDeviceCategory").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        var until=DateTime.UtcNow.AddSeconds(12);
        while(categorySaveBusy&&DateTime.UtcNow<until)await Task.Delay(50);
        check("Registered category saved and read back through actual WPF and HTTPS",!categorySaveBusy&&EngineData.Devices.Single(r=>r.Key==key)["CategoryId"]=="Laptop");
        var after=await userSession.Call("/v2/policy");var bindingAfter=await userSession.Call("/v2/bindings");
        var oldPolicy=JsonNode.Parse(Json.P(before,"policy")!.Value.GetRawText())!;
        var newPolicy=JsonNode.Parse(Json.P(after,"policy")!.Value.GetRawText())!;
        var oldDevice=oldPolicy["devices"]!.AsArray().Single(d=>d!["deviceId"]!.GetValue<string>()==id)!;
        var newDevice=newPolicy["devices"]!.AsArray().Single(d=>d!["deviceId"]!.GetValue<string>()==id)!;
        if(oldDevice["metadata"] is null)newDevice.AsObject().Remove("metadata");else newDevice["metadata"]=oldDevice["metadata"]!.DeepClone();
        check("Category confirmation leaves rules, other devices and bindings unchanged",JsonNode.DeepEquals(oldPolicy,newPolicy)&&bindingBefore!.Value.GetRawText()==bindingAfter!.Value.GetRawText());
        ShowDeviceDetails(EngineData.Devices.Single(r=>r.Key==key));
        UpdateLayout();await Task.Delay(100);
        Find("EditDeviceCategory").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        UpdateLayout();await Task.Delay(100);
        var resetChoice=Descendants(Surface).OfType<ComboBox>().Single(c=>AutomationProperties.GetAutomationId(c)=="DeviceCategoryChoice");
        check("Category editor opens with saved manual selection",Equals(resetChoice.SelectedValue,"Laptop"));
        resetChoice.SelectedValue="";
        Find("SaveDeviceCategory").RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
        until=DateTime.UtcNow.AddSeconds(12);
        while(categorySaveBusy&&DateTime.UtcNow<until)await Task.Delay(50);
        var resetProof=await userSession.Call("/v2/policy");
        check("Actual WPF automatic option clears persisted manual category",
            !categorySaveBusy && Json.A(Json.P(resetProof,"policy"),"devices").Single(d=>Json.S(d,"deviceId")==id)
                .GetProperty("metadata").GetProperty("type").GetString()=="" &&
            string.IsNullOrEmpty(EngineData.Devices.Single(r=>r.Key==key).Raw("ConfirmedType")));
        await SaveDeviceCategory(key,"Laptop");
        await EnginePolling!.PollOnceAsync();
        check("Manual category survives another poll with separate automatic suggestion",
            EngineData.Devices.Single(r=>r.Key==key)["CategoryId"]=="Laptop" &&
            EngineData.Devices.Single(r=>r.Key==key).Raw("AutomaticCategoryId") is not null);
        try {await SaveDeviceCategory("observation:"+Guid.NewGuid(),"Laptop");check("Provisional category save denied",false);}catch(InvalidOperationException){check("Provisional category save denied",true);}
        foreach(var english in new[]{false,true})foreach(var light in new[]{false,true})
        {
            ChangeLanguage(english);ChangeTheme(light);Width=1000;Height=800;Navigate("Eszközök");await Task.Delay(120);
            check("Primary Devices table has only five user-facing columns "+english+light,EngineGrid!.Columns.Count==5&&EngineGrid.Columns.OfType<DataGridTextColumn>().All(c=>
                c.Binding is System.Windows.Data.Binding b&&b.Path.Path is not ("[Identity]" or "[Binding]" or "[Id]" or "[Source]")));
            var row=EngineData.Devices.Single(r=>r.Key==key);EngineGrid.SelectedItem=row;
            await EnginePolling!.PollOnceAsync();await Task.Delay(70);
            check("Selection preserved across refresh "+english+light,EngineGrid.SelectedItem is EngineRow selected&&selected.Key==key);
            var search=Descendants(Surface).OfType<TextBox>().Single(t=>AutomationProperties.GetAutomationId(t)=="EngineDeviceSearch");
            search.Text="192.0.2.200";
            check("Device search keeps matching provisional observation "+english+light,EngineGrid.Items.Cast<EngineRow>().Any(r=>r["Address"].Contains("192.0.2.200"))&&EngineGrid.Items.Cast<EngineRow>().All(r=>r["Address"].Contains("192.0.2.200")));
            search.Text="";EngineGrid.SelectedItem=row;EngineGrid.ScrollIntoView(row);UpdateLayout();
            var dpi=VisualTreeHelper.GetDpi(Surface);var image=new RenderTargetBitmap(Math.Max(1,(int)(Surface.ActualWidth*dpi.DpiScaleX)),Math.Max(1,(int)(Surface.ActualHeight*dpi.DpiScaleY)),dpi.PixelsPerInchX,dpi.PixelsPerInchY,PixelFormats.Pbgra32);image.Render(Surface);
            var encoder=new PngBitmapEncoder();encoder.Frames.Add(BitmapFrame.Create(image));using var file=File.Create(Path.Combine(output,$"devices-{(english?"en":"hu")}-{(light?"light":"dark")}.png"));encoder.Save(file);
        }
        ChangeLanguage(false);ChangeTheme(false);Width=1360;Height=850;Navigate("Eszközök");
    }

    async Task RunDeviceDetailsPresentationChecks(string output,Action<string,bool> check)
    {
        var source=EngineData.Devices.First(r=>r["Address"].Contains("192.0.2.200"));
        var cases=new[]{("unknown","Unknown","","CURRENT","","",false),
            ("confirmed","Laptop","Laptop","CURRENT","Fixture user name","192.0.2.10",true),
            ("suggested","Printer","","CURRENT","fixture-printer","192.0.2.200",true),
            ("stale","Printer","","STALE","fixture-printer","192.0.2.200",true),
            ("conflict","Unknown","","CONFLICT","fixture-conflict","192.0.2.200",true),
            ("long-ipv6","Unknown","","CURRENT",new string('x',180)+"-host",string.Join(", ",Enumerable.Range(1,8).Select(i=>"2001:db8::"+i)),true),
            ("incomplete","Unknown","","CURRENT","fixture-empty","",false)};
        foreach(var english in new[]{false,true})foreach(var light in new[]{false,true})
        {
            ChangeLanguage(english);ChangeTheme(light);Width=1000;Height=800;Navigate("Eszközök");
            foreach(var (scenario,type,confirmed,state,name,addresses,observed) in cases)
            {
                var row=new EngineRow("observation:"+Guid.NewGuid());
                row.Update(new Dictionary<string,string?> { ["Name"]=name,["Id"]=Guid.NewGuid().ToString(),["CategoryId"]=type,
                    ["Category"]=DeviceIconPresentation.Label(HostsGuardian.Core.Services.DeviceTypes.Find(type)!),["ConfirmedType"]=confirmed,
                    ["Recognition"]=confirmed!=""?Loc.Pick("Megerősített","Confirmed"):state=="CONFLICT"?Loc.Pick("Ellentmondó bizonyíték","Conflicting evidence"):type=="Unknown"?Loc.Pick("Ismeretlen","Unknown"):Loc.Pick("Javasolt","Suggested"),
                    ["CategoryState"]=state,["Address"]=addresses,["ObservationId"]=observed?source.Raw("ObservationId"):null,
                    ["Seen"]=observed?source.Raw("Seen"):null,["Source"]="/v2/discovery",["CategoryEvidence"]="legacy-v1 / diagnostic fixture",
                    ["Identity"]="Provisional fixture",["Binding"]="No validated binding" });
                ShowDeviceDetails(row);UpdateLayout();await Task.Delay(25);
                var basic=Descendants(editorOverlay!).OfType<StackPanel>().Single(p=>AutomationProperties.GetAutomationId(p)=="DeviceDetailsBasic");
                var advanced=Descendants(editorOverlay!).OfType<Expander>().Single(p=>AutomationProperties.GetAutomationId(p)=="DeviceDetailsAdvanced");
                var basicText=string.Join("\n",Descendants(basic).OfType<TextBlock>().Select(t=>t.Text));
                var initiallyHidden=!advanced.IsExpanded&&!Descendants(basic).OfType<TextBox>().Any()&&!basicText.Contains("legacy-v1")&&!basicText.Contains("/v2/");
                var expected=confirmed!=""?Loc.Pick("Megerősített","Confirmed"):state=="STALE"?Loc.Pick("Elavult","Stale"):row["Recognition"];
                // P2 explicitly displays Unknown as well as user-confirmed categories.
                var recognitionShown=basicText.Contains(expected) && basicText.Contains(row["Category"]);
                var primaryOnly=scenario!="long-ipv6" || basicText.Contains("2001:db8::1")&&!basicText.Contains("2001:db8::8");
                if(scenario=="unknown")CaptureDetails("details-"+(english?"en":"hu")+"-"+(light?"light":"dark")+"-basic.png");
                advanced.IsExpanded=true;UpdateLayout();await Task.Delay(25);
                var json=Descendants(advanced).OfType<TextBox>().Single(t=>AutomationProperties.GetAutomationId(t)=="DeviceDetailsJson");
                var technical=string.Join("\n",Descendants(advanced).OfType<TextBlock>().Select(t=>t.Text));
                var diagnosticsKept=json.IsReadOnly&&json.FontFamily.Source=="Consolas"&&technical.Contains("legacy-v1")&&technical.Contains("No validated binding")&&
                    (observed?json.Text.Contains("observationDeviceId"):json.Text.Contains(Loc.Pick("Nincs aktuális megfigyelés.","No current observation.")));
                if(scenario=="suggested")CaptureDetails("details-"+(english?"en":"hu")+"-"+(light?"light":"dark")+"-advanced.png");
                advanced.IsExpanded=false;UpdateLayout();
                check("Device details hierarchy, diagnostics and toggle "+scenario+" "+english+light,
                    initiallyHidden&&primaryOnly&&recognitionShown&&diagnosticsKept&&!advanced.IsExpanded&&
                    Descendants(basic).OfType<System.Windows.Shapes.Path>().Any(p=>p.Data!=null)==(type!="Unknown")&&
                    Descendants(basic).OfType<Button>().Any(b=>AutomationProperties.GetAutomationId(b)=="EditDeviceCategory"));
                CloseModal();
            }
        }
        ChangeLanguage(false);ChangeTheme(false);Width=1360;Height=850;Navigate("Eszközök");

        void CaptureDetails(string name)
        {
            var dpi=VisualTreeHelper.GetDpi(Surface);var image=new RenderTargetBitmap(Math.Max(1,(int)(Surface.ActualWidth*dpi.DpiScaleX)),Math.Max(1,(int)(Surface.ActualHeight*dpi.DpiScaleY)),dpi.PixelsPerInchX,dpi.PixelsPerInchY,PixelFormats.Pbgra32);image.Render(Surface);
            var encoder=new PngBitmapEncoder();encoder.Frames.Add(BitmapFrame.Create(image));using var file=File.Create(Path.Combine(output,name));encoder.Save(file);
        }
    }
}
